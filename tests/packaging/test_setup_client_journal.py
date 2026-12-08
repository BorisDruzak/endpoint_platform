"""Windows PowerShell5.1 state-machine admission with actual atomic file I/O.

Native execution and HTTP are deliberately replaced; this is not live acceptance.
"""
import os
import json
from pathlib import Path
import subprocess
import pytest
from endpoint_contracts.setup_updates import SetupProgressV1

SCRIPT = Path(__file__).resolve().parents[2] / 'packaging/windows/EndpointSetupUpdater.ps1'


@pytest.mark.skipif(os.name != 'nt', reason='Windows file-sharing semantics')
@pytest.mark.parametrize('case', ['releases', 'busy', 'mismatch'])
def test_cached_setup_sharing_has_bounded_file_retry(tmp_path, case):
    harness = tmp_path / 'artifact-lock.ps1'
    harness.write_text(r'''
param($Script,$Root,$Case)
$ErrorActionPreference='Stop';$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'source parse failed'}
foreach($function in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
    Invoke-Expression $function.Extent.Text
}
function Assert-AdministrativePath($Path){}
function Start-Sleep {
    param([int]$Milliseconds)
    if($Milliseconds -le 0 -or $Milliseconds -gt 2000){throw 'unbounded retry delay'}
    $script:retries++
    if($Case -ceq 'releases' -and $script:retries -eq 1){$script:handle.Dispose()}
}
$file=Join-Path $Root 'Setup.exe'
[IO.File]::WriteAllText($file,'test payload')
$hash=(Get-FileHash -LiteralPath $file).Hash
if($Case -ceq 'mismatch'){$hash='0'*64}
$job=@{release=@{size=(Get-Item -LiteralPath $file).Length;sha256=$hash}}
$script:retries=0
$script:handle=$null
if($Case -cne 'mismatch'){$script:handle=[IO.File]::Open($file,'Open','Read','None')}
$failure=$null
try{Get-SetupArtifact $job $file}catch{$failure=$_.Exception.Message}finally{
    if($script:handle){$script:handle.Dispose()}
}
switch($Case){
    'releases' {if($failure -or $script:retries -ne 1){throw "did not retry released handle: $failure"}}
    'busy' {
        if($failure -cne 'artifact_file_busy' -or $script:retries -ne 3){throw "wrong bounded failure: $failure"}
        if((Get-PermanentFailureCode $failure) -cne 'artifact_file_busy'){throw 'missing progress code'}
    }
    'mismatch' {if($failure -cne 'cached_artifact_differs' -or $script:retries){throw 'integrity failure retried'}}
}
if([IO.File]::ReadAllText($file) -cne 'test payload'){throw 'protected cache was altered'}
''', encoding='ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(harness),
         str(SCRIPT), str(tmp_path), case],
        env=dict(os.environ, PSModulePath=str(Path(os.environ['SystemRoot']) /
                                             'System32/WindowsPowerShell/v1.0/Modules')),
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell5.1 exception handling')
@pytest.mark.parametrize(('kind', 'stage', 'native_started', 'local_code', 'progress'), [
    ('infected_hresult', 'download', False, 'artifact_security_blocked', 'blocked'),
    ('deleted_win32', 'download', False, 'artifact_security_blocked', 'blocked'),
    ('access_denied', 'download', False, 'client_run_failed', None),
    ('infected_hresult', 'preflight', False, 'client_run_failed', None),
    ('deleted_win32', 'native_setup', True, 'client_run_failed', 'recovery_required'),
])
def test_observer_reports_explicit_artifact_security_denial_before_native(
    tmp_path, kind, stage, native_started, local_code, progress,
):
    harness = tmp_path / 'artifact-security.ps1'
    harness.write_text(r'''
param($Script,$Kind,$Stage,$NativeStarted)
$ErrorActionPreference='Stop';$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'source parse failed'}
foreach($function in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
    Invoke-Expression $function.Extent.Text
}
function Start-Sleep { throw 'security error was retried' }
function Save-ClientStatus($code,$job,$line){
    @{local=$code;calls=$script:calls} | ConvertTo-Json -Compress
}
function Send-Progress($job,$phase,$proof,$code){
    @{phase=$phase;code=$code;proof=$proof} | ConvertTo-Json -Compress
}
$script:Stage=$Stage
$script:calls=0
$native=$NativeStarted -ceq 'true'
$script:CurrentJob=@{phase=$(if($native){'installing'}else{'downloading'});native_started=$native;report=$null}
$cause=switch($Kind){
    'infected_hresult' {[IO.IOException]::new('private file details',[int]-2147024671)}
    'deleted_win32' {[ComponentModel.Win32Exception]::new(226,'private file details')}
    'access_denied' {[UnauthorizedAccessException]::new('private file details')}
}
$rootTry=$ast.EndBlock.Statements |
    Where-Object { $_ -is [Management.Automation.Language.TryStatementAst] } |
    Select-Object -Last 1
$entryCatch=$rootTry.CatchClauses[0].Body.Extent.Text
. ([ScriptBlock]::Create('try {
    Invoke-SetupArtifactFileOperation {
        $script:calls++
        throw [InvalidOperationException]::new("outer wrapper", $cause)
    }
} catch ' + $entryCatch))
''', encoding='ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(harness),
         str(SCRIPT), kind, stage, str(native_started).lower()],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 20, result.stdout + result.stderr
    assert not result.stderr
    observed = [json.loads(line) for line in result.stdout.splitlines()]
    reports = [] if progress is None else [{
        'phase': progress,
        'code': local_code if progress == 'blocked' else 'native_observation_unavailable',
        'proof': None,
    }]
    assert observed == [*reports, {'local': local_code, 'calls': 1}]


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell5.1 TLS exception types')
@pytest.mark.parametrize(('profile', 'expected'), [
    ('modern', 'SystemDefault'),
    ('legacy', 'Tls12'),
    ('legacy_new_framework', 'SystemDefault'),
    ('different_edition', 'SystemDefault'),
    ('unknown_framework', 'SystemDefault'),
    ('legacy_custom_validation', 'reject'),
])
def test_observer_selects_tls_without_overriding_certificate_validation(tmp_path, profile, expected):
    harness = tmp_path / 'system-tls.ps1'
    harness.write_text(r'''
param($Script,$Profile,$Expected)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
foreach($function in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
    Invoke-Expression $function.Extent.Text
}
function Get-ItemPropertyValue([string]$LiteralPath,[string]$Name,[string]$ErrorAction){
    if($Name -ceq 'CurrentBuild'){
        if($Profile -ceq 'modern'){return '26100'}
        return '14393'
    }
    if($Name -ceq 'EditionID'){
        if($Profile -ceq 'different_edition'){return 'EnterpriseSEval'}
        return 'EnterpriseS'
    }
    if($Name -ceq 'Release'){
        if($Profile -ceq 'legacy_new_framework'){return 528049}
        if($Profile -ceq 'unknown_framework'){return $null}
        return 394802
    }
    throw 'unexpected registry property'
}
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls
if($Expected -ceq 'reject'){
    [Net.ServicePointManager]::ServerCertificateValidationCallback={ $false }
    $failure=$null
    try {Initialize-ObserverTls}catch{$failure=$_.Exception.Message}
    if($failure -cne 'default_os_tls_required' -or
       [Net.ServicePointManager]::SecurityProtocol -ne [Net.SecurityProtocolType]::Tls -or
       $null -eq [Net.ServicePointManager]::ServerCertificateValidationCallback){throw 'custom validation was accepted or overwritten'}
}else{
    Initialize-ObserverTls
    if([Net.ServicePointManager]::SecurityProtocol.ToString() -cne $Expected -or
       $null -ne [Net.ServicePointManager]::ServerCertificateValidationCallback){throw 'unexpected Observer TLS policy'}
}
''', encoding='ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(harness),
         str(SCRIPT), profile, expected],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell5.1 TLS exception types')
@pytest.mark.parametrize(('case', 'expected'), [
    ('os_default', 'default_os_tls_required'),
    ('trust', 'endpoint_tls_trust_failed'),
    ('handshake', 'endpoint_tls_handshake_failed'),
    ('dns', 'client_run_failed'),
    ('unexpected', 'client_run_failed'),
])
def test_observer_records_bounded_tls_reason_without_assignment_failure(tmp_path, case, expected):
    harness = tmp_path / 'tls-error.ps1'
    harness.write_text(r'''
param($Script,$Case,$Expected)
$ErrorActionPreference='Stop';$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'source parse failed'}
foreach($function in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
    Invoke-Expression $function.Extent.Text
}
$exception=switch($Case){
    'os_default' {[InvalidOperationException]::new('default_os_tls_required')}
    'trust' {[Net.WebException]::new('diagnostic detail', [Net.WebExceptionStatus]::TrustFailure)}
    'handshake' {[Net.WebException]::new('diagnostic detail', [Net.WebExceptionStatus]::SecureChannelFailure)}
    'dns' {[Net.WebException]::new('diagnostic detail', [Net.WebExceptionStatus]::NameResolutionFailure)}
    'unexpected' {[InvalidOperationException]::new('diagnostic detail')}
}
$wrapped=[InvalidOperationException]::new('request failed', $exception)
$code=Get-LocalFailureCode $wrapped
if($code -cne $Expected){throw "unexpected status: $code"}
if(Get-PermanentFailureCode $code){throw 'reported an assignment failure for a local diagnostic'}
''', encoding='ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(harness),
         str(SCRIPT), case, expected],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell5.1 audit correlation')
def test_observer_reports_only_bounded_support_receipts_and_deduplicates(tmp_path):
    from endpoint_contracts.setup_updates import SUPPORT_SETUP_FAILURE_CODES

    allowed = tmp_path / 'support-codes.json'
    allowed.write_text(json.dumps(sorted(SUPPORT_SETUP_FAILURE_CODES)), encoding='ascii')
    harness = tmp_path / 'support-report.ps1'
    harness.write_text(r'''
param($Script,$Root)
$ErrorActionPreference='Stop';Set-StrictMode -Version 2
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'source parse failed'}
foreach($function in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
    Invoke-Expression $function.Extent.Text
}
$script:ProgramData=$Root;$script:StateRoot=$Root;$script:DeviceId='known-device'
$script:reports=@();$script:cursor=$null
$path=Join-Path $Root 'Endpoint Platform\Installer\support-install-result.json'
[IO.Directory]::CreateDirectory((Split-Path $path))|Out-Null
[IO.File]::WriteAllText($path,'receipt')
function Read-AdministrativeRecord($file,[switch]$OperatorResult){
    if($file -cne $path -or !$OperatorResult){throw 'bad receipt boundary'}
    return $script:receipt
}
function Read-BoundedJson($file,$limit){return $script:cursor}
function Write-PrivateJson($file,$content){$script:cursor=$content}
function Invoke-EndpointJson($method,$route,$payload){
    if($method -cne 'POST' -or $route -cne '/agent/v1/setup-updates/support-install-result'){throw 'bad route'}
    $script:reports+=,$payload
}
$script:receipt=[pscustomobject]@{schema_version='endpoint_support_install_result_v1'; installed=$false;
    status='unavailable'; error_code='support_dependency_recovery_required';
    prerequisite_reason='worker_lock_held'; updated_at=[DateTimeOffset]::UtcNow.ToString('o')}
Send-SupportInstallResult
Send-SupportInstallResult
if($script:reports.Count -ne 1 -or $script:reports[0].reason -cne 'worker_lock_held' -or $script:reports[0].installed -or $script:reports[0].ContainsKey('error_code')){throw 'legacy hold was not sent once in its original shape'}
$script:receipt.updated_at=[DateTimeOffset]::UtcNow.AddSeconds(1).ToString('o')
$script:receipt.prerequisite_reason='private detail';Send-SupportInstallResult
if($script:reports.Count -ne 1){throw 'unbounded reason was reported'}
$script:receipt.installed=$true;$script:receipt.status='installed';$script:receipt.error_code=$null
Send-SupportInstallResult
if($script:reports.Count -ne 2 -or !$script:reports[1].installed -or $null -ne $script:reports[1].reason){throw 'success did not clear the hold'}
$script:receipt.updated_at=[DateTimeOffset]::UtcNow.AddDays(-31).ToString('o');Send-SupportInstallResult
if($script:reports.Count -ne 2){throw 'stale result was reported'}
$script:receipt.installed=$false;$script:receipt.status='unavailable';$script:receipt.error_code='support_install_failed'
$script:receipt.updated_at=[DateTimeOffset]::UtcNow.AddSeconds(2).ToString('o')
$script:receipt.PSObject.Properties.Remove('prerequisite_reason')
Send-SupportInstallResult
if($script:reports.Count -ne 2){throw 'old provider was sent an unsupported failure'}
Send-SupportInstallResult $true
Send-SupportInstallResult $true
if($script:reports.Count -ne 3 -or $script:reports[2].error_code -cne 'support_install_failed' -or $script:reports[2].installed){throw 'negotiated failure was not sent once'}
$script:receipt.updated_at=[DateTimeOffset]::UtcNow.AddSeconds(3).ToString('o')
$script:receipt.error_code='private_exception';Send-SupportInstallResult $true
if($script:reports.Count -ne 3){throw 'unknown failure code was reported'}
$supported=Get-Content -Raw -LiteralPath (Join-Path $Root 'support-codes.json')|ConvertFrom-Json
foreach($code in $supported){
 $count=$script:reports.Count
 $script:receipt.updated_at=[DateTimeOffset]::UtcNow.AddSeconds($count+2).ToString('o')
 $script:receipt.error_code=$code
 Send-SupportInstallResult $true
 if($script:reports.Count -ne ($count+1)){throw "missing public Support code $code"}
 if($code -ceq 'support_dependency_recovery_required'){
  if($script:reports[-1].ContainsKey('error_code')){throw 'legacy recovery shape changed'}
 }elseif($script:reports[-1].error_code -cne $code){throw 'public Support code changed'}
}
''', encoding='ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(harness), str(SCRIPT), str(tmp_path)],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell5.1 audit correlation')
@pytest.mark.parametrize('scenario', ['exact', 'zero', 'signed-exit', 'missing-start', 'other-image', 'pid-reuse', 'later-boot',
                                     'duplicate-exit', 'bad-status', 'stale-start', 'log-cleared',
                                     'audit-dropped', 'kernel-boundary'])
def test_exit_recovery_requires_unambiguous_security_process_audit(tmp_path, scenario):
    harness = tmp_path / 'audit.ps1'
    harness.write_text(r'''
param($Script,$Scenario)
$ErrorActionPreference='Stop';$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'source parse failed'}
foreach($f in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
    Invoke-Expression $f.Extent.Text
}
$setup='C:\ProgramData\EndpointPlatformSetupUpdates\jobs\operation\Setup.exe'
$parent='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$created=[DateTimeOffset]'2026-11-28T11:36:05.0000000Z'
$boot=@{id=4608;record=10;time=$created.AddMinutes(-5);source='Microsoft-Windows-Security-Auditing'}
$start=@{id=4688;record=20;time=$created.AddMilliseconds(15);path=$setup;parent=$parent;process_id=600;
    sid='S-1-5-18';logon='0x3e7';source='Microsoft-Windows-Security-Auditing'}
$exit=@{id=4689;record=22;time=$created.AddSeconds(95);path=$setup;process_id=600;
    sid='S-1-5-18';logon='0x3e7';status='0x15';source='Microsoft-Windows-Security-Auditing'}
$records=@($start,$exit)
$nextBoot=$null
switch($Scenario){
    'zero' {$exit.status='0x0'}
    'signed-exit' {$exit.status='0xc0000005'}
    'missing-start' {$records=@($exit)}
    'other-image' {$exit.path='C:\Other\Setup.exe'}
    'pid-reuse' {$other=$start.Clone();$other.record=21;$other.time=$created.AddSeconds(20);$records=@($start,$other,$exit)}
    'later-boot' {$other=$boot.Clone();$other.record=21;$other.time=$created.AddSeconds(20);$records=@($start,$other,$exit)}
    'duplicate-exit' {$other=$exit.Clone();$other.record=23;$records=@($start,$exit,$other)}
    'bad-status' {$exit.status='21'}
    'stale-start' {$start.time=$created.AddSeconds(2)}
    'log-cleared' {$records=@($start,@{id=1102;record=21;time=$created.AddSeconds(20)},$exit)}
    'audit-dropped' {$records=@($start,@{id=1101;record=21;time=$created.AddSeconds(20)},$exit)}
    'kernel-boundary' {$nextBoot=$created.AddSeconds(94)}
}
$parsed=[pscustomobject]@{Id=4689;RecordId=22;TimeCreated=$created.UtcDateTime;ProviderName=$exit.source}
$parsed|Add-Member ScriptMethod ToXml {
    return '<Event><EventData><Data Name="ProcessId">0x258</Data><Data Name="Status">0x15</Data><Data Name="CommandLine">private</Data></EventData></Event>'
}
$projection=ConvertFrom-SetupAuditEvent $parsed
if($projection.process_id -ne 600 -or $projection.status -cne '0x15' -or $projection.ContainsKey('CommandLine')){
    throw 'unexpected Windows event projection'
}
$out=Find-SetupAuditExit 600 $created $setup $parent $boot $records $nextBoot
if($Scenario -cin @('exact','zero','signed-exit')){
    $code=@{'exact'=21;'zero'=0;'signed-exit'=-1073741819}[$Scenario]
    if($out.code -ne $code -or $out.ended -cne $exit.time.UtcDateTime.ToString('o')){throw 'missing real exit'}
}elseif($null -ne $out){throw 'ambiguous evidence accepted'}
''', encoding='ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(harness), str(SCRIPT), scenario],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell5.1 durable observer journal')
@pytest.mark.parametrize('case', ['restored', 'restored_held', 'same_path_wrong_marker', 'save_error'])
def test_audited_exit_uses_the_original_launch_marker_and_saves_only_verified_result(tmp_path, case):
    harness = tmp_path / 'restore-exit.ps1'
    harness.write_text(r'''
param($Script,$Root,$Case)
$ErrorActionPreference='Stop';$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
foreach($f in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
    Invoke-Expression $f.Extent.Text
}
$script:StateRoot=$Root
function Assert-AdministrativePath($Path){}
function Read-AdministrativeRecord($Path){Read-BoundedJson $Path}
function Assert-SignedFile($Path,$Sha){if($Sha -cne ('a'*64)){throw 'invalid fixture identity'}}
function Get-SetupAuditTimeline { $script:queries++; return @{boot=@{};records=@()} }
function Find-SetupAuditExit { return @{code=21;ended='2026-11-28T11:37:40.0000000Z'} }
if($Case -ceq 'save_error'){function Save-Job($job){throw 'cannot save'}}
$script:queries=0
$assignment='c2153a16-af63-41c2-905b-62f751452f31'
$attempt='4919d033-95fc-434f-8e43-ed0623e9aaba'
$phase=if($Case -ceq 'restored_held'){'recovery_required'}else{'installing'}
$job=[pscustomobject]@{assignment_id=$assignment;attempt_id=$attempt;phase=$phase;release=@{sha256=('a'*64)};
    native_started=$true;native_pid=600;native_created='2026-11-28T11:36:05.0000000Z';native_exit=$null;native_ended=$null}
$dir=Get-JobRoot $assignment;New-Item -ItemType Directory -Force $dir|Out-Null
$setup=Join-Path $dir 'Setup.exe'
[IO.File]::WriteAllText($setup,'inert')
$marker=@{assignment_id=$assignment;attempt_id=$attempt;sha256=('a'*64);utc='2026-11-28T11:36:03.0000000Z'}
if($Case -ceq 'same_path_wrong_marker'){$marker.attempt_id=$assignment}
Write-PrivateJson (Join-Path $dir 'native-started.json') $marker
$out=Restore-RecordedNativeExit $job $setup
$saved=Read-BoundedJson (Join-Path $dir 'job.json')
if($Case -cin @('restored','restored_held')){
    if(!$out -or $script:queries -ne 1 -or $saved.native_exit -ne 21 -or $saved.native_ended -cne '2026-11-28T11:37:40.0000000Z'){
        throw 'missing persisted audit result'
    }
    if(($saved.native_exit_hold_preserved -ceq $true) -ne ($Case -ceq 'restored_held')){throw 'hold classification changed'}
}elseif($out -or $saved -or $null -ne $job.native_exit -or $job.native_ended -or
        ($Case -ceq 'same_path_wrong_marker' -and $script:queries -ne 0)){throw 'invalid result saved'}
''', encoding='ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(harness), str(SCRIPT), str(tmp_path), case],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell5.1 file journal')
@pytest.mark.parametrize('fault', ['ack_loss', 'private_changed', 'native_failed',
                                  'profile_block', 'profile_block_ack_loss', 'profile_block_wrong_attempt',
                                  'start_ack_loss_drift_on_replay', 'start_ack_loss_drift_before_native',
                                  'ack_then_observer_conflict', 'ack_then_already_current', 'preflight_digest_mismatch',
                                  'preflight_agent_stopped', 'preflight_core_mismatch'])
def test_client_report_ack_loss_retries_report_without_a_second_native_launch(tmp_path, fault):
    harness = tmp_path / 'journal.ps1'
    harness.write_text(r'''
param($Script,$Root,$Fault)
$ErrorActionPreference='Stop';$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'source parse failed'}
foreach($f in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){Invoke-Expression $f.Extent.Text}
$script:StateRoot=$Root;$script:ClientRoot=$Root;$script:InstallerState=Join-Path $Root 'installer-state'
$script:WirePath=Join-Path $Root 'wire.jsonl'
$script:ProgramData=$Root;$script:AgentRoot=$Root;$script:ClientVersion='1.0.2'
$script:DeviceId='11111111-1111-4111-8111-111111111111';$script:NativeStarts=0;$script:AppliedReports=0;$script:RemotePhase='assigned'
$script:StartReports=0
$script:Assignment='22222222-2222-4222-8222-222222222222';$script:Revision='b'*40;$script:Msi='c'*64
function Assert-System{}
function Assert-AdministrativePath($path){}
function Assert-SignedFile($path,$sha){}
function Initialize-EndpointClient{}
function New-AdministrativeDirectory($path){New-Item -ItemType Directory -Path $path -Force|Out-Null}
function Get-ClientHello{
 $hash=if($Fault -ceq 'preflight_digest_mismatch'){'f'*64}else{$script:Msi}
 $ready=!($Fault -ceq 'preflight_agent_stopped' -and $script:RemotePhase -ceq 'verified')
 $core=if($Fault -ceq 'preflight_core_mismatch'){'3.2.156'}else{'3.2.157'}
 return @{ready=$ready;core_version=$core;foundation_version='3.2.158';foundation_msi_sha256=$hash;client_version='1.0.14'}
}
function Get-CompanionSessions{return @()}
function Restore-Companions($job){return $true}
function Get-PrivateSnapshot{$value=if($Fault -ceq 'private_changed' -and $script:NativeStarts){'changed'}else{'credential metadata'};return @{'device-credential'=$value;'enrollment-identity.json'='identity metadata';'endpoint-origin'='origin metadata';'endpoint-ca.crt'='CA metadata'}}
function Get-CimInstance{return [pscustomobject]@{State='Running';StartName='LocalSystem'}}
function Test-CoreOrNativeBusy{return $false}
function Get-SetupArtifact($job,$path){[IO.File]::WriteAllText($path,'inert test fixture')}
function Read-SetupPreflight($path){
 $version=if($script:NativeStarts){'3.2.158'}else{'3.2.157'}
 $eligibility=if($script:NativeStarts){'ALREADY_CURRENT'}else{'READY_FOR_SETUP_UPGRADE'}
 if($script:RemotePhase -ceq 'installing' -and $Fault -ceq 'ack_then_observer_conflict'){
  $eligibility='OBSERVER_DESTINATION_CONFLICT'
 }
 if($script:RemotePhase -ceq 'installing' -and $Fault -ceq 'ack_then_already_current'){
  $eligibility='ALREADY_CURRENT';$version='3.2.158'
 }
 return [pscustomobject]@{schema_version='endpoint_windows_fleet_preflight_v1';target_version='3.2.158';eligibility=$eligibility;
  foundation=@{version='3.2.158';native_verified=$true;source_revision=$script:Revision;package_sha256=$script:Msi};
  core=@{version=$version;verified=$true;origin='msi';source_revision=$script:Revision;package_sha256=$script:Msi};
  provenance=@{verified=$true;conflict=$false};pending=@{active_or_degraded=$false};disk=@{sufficient=$true};
  services=@{EndpointAgent=@{identity_valid=$true;state='running';start_mode='automatic'};EndpointAgentUpdater=@{identity_valid=$true;start_mode='manual'}}}
}
function Observe-InstalledRuntime($job){return @{duration_seconds=180;samples=6;sensor_count=1;sensor_cpu_percent_max=0;services_stable=$true;companions_stable=$true;connected=$true}}
function Invoke-NativeSetup($job,$path){$script:NativeStarts++;$job.native_started=$true;$job.native_exit=$(if($Fault -ceq 'native_failed'){16}else{0});Save-Job $job}
function Invoke-EndpointJson($method,$path,$body){
 if($path -ceq '/agent/v1/setup-updates/hello'){return @{device_id=$script:DeviceId}}
 if($path.EndsWith('/status')){return @{phase=$script:RemotePhase}}
 if($path.EndsWith('/progress')){
  [IO.File]::AppendAllText($script:WirePath,($body|ConvertTo-Json -Depth 24 -Compress)+"`n",[Text.UTF8Encoding]::new($false))
  if($body.phase -ceq 'installing' -and $Fault.StartsWith('ack_then_') -and $script:RemotePhase -ceq 'verified'){
   $script:RemotePhase='installing';throw 'simulated_response_lost_after_commit'
  }
  if($body.phase -ceq 'installing' -and !$body.safe_code -and $Fault.StartsWith('start_ack_loss_drift')){
   $script:StartReports++;$script:RemotePhase='installing'
   if($script:StartReports -eq 1){throw 'simulated_response_lost_after_commit'}
   $denyAt=if($Fault -ceq 'start_ack_loss_drift_on_replay'){2}else{3}
   if($script:StartReports -ge $denyAt){throw 'api_status_409'}
  }
  if($body.phase -ceq 'installing' -and $Fault.StartsWith('profile_block')){
   $script:StartReports++;$script:RemotePhase='blocked'
   if($Fault -ceq 'profile_block_ack_loss' -and $script:StartReports -eq 1){throw 'simulated_response_lost_after_commit'}
   $attempt=if($Fault -ceq 'profile_block_wrong_attempt'){'33333333-3333-4333-8333-333333333333'}else{$body.attempt_id}
   return @{assignment_id=$script:Assignment;attempt_id=$attempt;phase='blocked';safe_code='windows_profile_qualification_changed'}
  }
  $script:RemotePhase=$body.phase
  if($body.phase -ceq 'applied'){$script:AppliedReports++;if($Fault -ceq 'ack_loss' -and $script:AppliedReports -eq 1){throw 'simulated_response_lost_after_commit'}}
  return @{assignment_id=$script:Assignment;attempt_id=$body.attempt_id;phase=$body.phase}
 }
 if($path.EndsWith('/recommendation')){
  if($script:RemotePhase -cin @('applied','blocked')){return $null}
  return [pscustomobject]@{schema_version='windows_setup_recommendation_v1';device_id=$script:DeviceId;assignment_id=$script:Assignment;
   release=[pscustomobject]@{schema_version='windows_setup_release_v1';version='3.2.158';artifact_name='Setup.exe';size=10;sha256=('a'*64);msi_sha256=$script:Msi;source_revision=$script:Revision;tray_sha256=('d'*64);sensor_sha256=('e'*64)}}
 }
 throw 'unexpected API operation'
}
$lost=$false
try{Invoke-SetupClient}catch{if($_.Exception.Message -ceq 'simulated_response_lost_after_commit'){$lost=$true}elseif($Fault -cne 'profile_block_wrong_attempt' -or $_.Exception.Message -cne 'progress_ack_differs'){throw}}
if($Fault.StartsWith('preflight_')){
 $cached=Get-ActiveJob
 if($script:NativeStarts -ne 0 -or $cached.phase -cne 'verified' -or $cached.report -or $script:RemotePhase -cne 'verified'){throw 'source mismatch reached native start'}
 $Fault='healthy';Invoke-SetupClient
 if($script:NativeStarts -ne 1 -or $script:RemotePhase -cne 'applied'){throw 'unchanged verified assignment did not recover'}
 return
}
if($Fault.StartsWith('ack_then_')){
 if(!$lost){throw 'missing committed start'}
 try{Invoke-SetupClient}catch{Report-ClientFailure $script:CurrentJob (Get-PermanentFailureCode $_.Exception.Message)}
 $cached=Get-ActiveJob
 if($cached.phase -cne 'recovery_required' -or $cached.report -or $cached.native_started){throw 'missing recovery receipt'}
 Invoke-SetupClient
 if($script:NativeStarts -ne 0 -or $script:RemotePhase -cne 'recovery_required'){throw 'unobserved native operation resumed'}
 return
}
if($Fault.StartsWith('start_ack_loss_drift')){
 $cached=Get-ActiveJob
 if(!$lost -or $cached.phase -cne 'verified' -or $cached.report.phase -cne 'installing'){throw 'pending start missing after lost acknowledgement'}
 $denied=$false
 try{Invoke-SetupClient}catch{if($_.Exception.Message -ceq 'api_status_409'){$denied=$true}else{throw}}
 $cached=Get-ActiveJob
 $expectedReports=if($Fault -ceq 'start_ack_loss_drift_on_replay'){2}else{3}
 if(!$denied -or $script:StartReports -ne $expectedReports -or $script:NativeStarts -ne 0 -or
    $cached.native_started -or $cached.report.phase -cne 'installing' -or $script:RemotePhase -cne 'installing'){throw 'start refusal did not preserve ownership without starting native'}
 return
}
if($Fault.StartsWith('profile_block')){
 $cached=Get-ActiveJob
 if($Fault -cne 'profile_block'){
  if($cached.phase -cne 'verified' -or $cached.report.phase -cne 'installing'){throw 'pending install was lost'}
  if($Fault -ceq 'profile_block_ack_loss' -and !$lost){throw 'test did not lose acknowledgement'}
  if($Fault -ceq 'profile_block_wrong_attempt'){
   if($script:NativeStarts -ne 0){throw 'wrong attempt executed native'}
   return
  }
 }
 Invoke-SetupClient
 $settled=Get-ActiveJob
 $expectedReports=if($lost){2}else{1}
 if($script:NativeStarts -ne 0 -or $script:StartReports -ne $expectedReports -or $settled.phase -cne 'blocked' -or $null -ne $settled.report -or $settled.native_started){throw 'blocked job executed native or did not settle'}
 return
}
if($script:NativeStarts -ne 1){throw 'first native attempt not observed'}
$cached=Get-ActiveJob
if($Fault -ceq 'ack_loss'){
 if(!$lost -or $cached.phase -cne 'verifying' -or $cached.report.phase -cne 'applied'){throw 'retry authority not durable'}
}elseif($cached.phase -cne 'recovery_required' -or $script:AppliedReports -ne 0){throw 'unhealthy native outcome released ownership or reported applied'}
Invoke-SetupClient
$settled=Get-ActiveJob
if($script:NativeStarts -ne 1){throw 'native operation replayed'}
if($Fault -ceq 'ack_loss'){
 if($script:AppliedReports -ne 2 -or $settled.phase -cne 'applied' -or $null -ne $settled.report){throw 'lost report did not settle'}
}elseif($settled.phase -cne 'recovery_required' -or $script:AppliedReports -ne 0){throw 'unsafe native outcome stopped holding ownership'}
Write-Output 'PASS: one native launch; two reports; durable accepted result'
''', encoding='utf-8')
    result = subprocess.run(['powershell.exe', '-NoProfile', '-File', str(harness), str(SCRIPT), str(tmp_path / 'state'), fault], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    # Validate the actual PowerShell-serialized body, including optional string
    # defaults, rather than accepting everything in the local HTTP substitute.
    for line in (tmp_path / 'state' / 'wire.jsonl').read_text(encoding='utf-8').splitlines():
        SetupProgressV1.model_validate(json.loads(line))
