"""The real wrapper orders native calls and postconditions without invoking MSI."""
import os
from pathlib import Path
import subprocess

import pytest


@pytest.mark.skipif(os.name!='nt',reason='actual PowerShell orchestration')
@pytest.mark.parametrize('case',['commit','old-failure','old-1601','old-1601-prepared','old-1601-metrics-unavailable','new-failure','old-reboot','new-reboot','pump-loss','end-failure','publication-loss',
    'late-legacy-browser','late-legacy-unknown','legacy-replacement-recovery','repair-commit','repair-failure','repair-publication-loss','replacement-recovery','prepared-commit','finalize-failure'])
def test_compound_wrapper_never_finalizes_failed_or_unsettled_native_work(tmp_path,case):
    source=Path(__file__).resolve().parents[2]/'packaging/windows/Install-EndpointAgentCanary.ps1'
    script=tmp_path/'compound.ps1'
    script.write_text(r'''param($Source,$Case)
$ErrorActionPreference='Stop';$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
foreach($name in @('Initialize-InstallerBridgeTypes','Assert-LegacyBrowserRemovalStillSafe','Invoke-CompoundFoundationUpgrade')){
 $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
 if($null -eq $node){throw 'compound orchestration is missing'}
 Invoke-Expression $node.Extent.Text
}
Initialize-InstallerBridgeTypes
if($Case -eq 'old-1601'){
 $type=[EndpointInstallerBridge.NativeTransaction]
 $driverFields=[Reflection.BindingFlags]'Instance,NonPublic'
 $sample=[Runtime.Serialization.FormatterServices]::GetUninitializedObject($type)
 $observeOld=$type.GetMethod('StartObservedOldCall',$driverFields)
 if(!$observeOld){throw 'missing worker-thread native observation seam'}
 Add-Type @'
using System;
using System.Threading;
public static class TestOldMsiReturn {
 public static readonly ManualResetEventSlim Release = new ManualResetEventSlim(false);
 public static int NativeThread, ClockThread;
 public static bool NativeReturning, ClockAfterNative;
 public static readonly DateTimeOffset FixedUtc = new DateTimeOffset(2026,11,28,7,54,9,TimeSpan.Zero);
 public static readonly Func<uint> Native = delegate {
   NativeThread=Thread.CurrentThread.ManagedThreadId;
   if(!Release.Wait(3000))throw new TimeoutException();
   Thread.Sleep(30);
   NativeReturning=true;
   return 1601;
 };
 public static readonly Func<uint> Faulted = delegate { throw new InvalidOperationException(); };
 public static readonly Func<DateTimeOffset> Clock = delegate {
   ClockThread=Thread.CurrentThread.ManagedThreadId;
   ClockAfterNative=NativeReturning;
   return NativeReturning ? FixedUtc : FixedUtc.AddSeconds(1);
 };
 public static readonly Func<DateTimeOffset> FailedClock = delegate { throw new InvalidOperationException(); };
}
'@
 $callerThread=[Threading.Thread]::CurrentThread.ManagedThreadId
 $call=$observeOld.Invoke($sample,@([TestOldMsiReturn]::Native,[TestOldMsiReturn]::Clock))
 try{
  if($null -ne $sample.DiagnosticOldResult -or $null -ne $sample.DiagnosticOldObservedAt -or
     $null -ne $sample.DiagnosticOldStartedAt -or $null -ne $sample.DiagnosticOldElapsedMs){throw 'uncompleted API has an observation'}
 }finally{[TestOldMsiReturn]::Release.Set()}
 if(!$call.Wait(3000)){throw 'test worker did not complete'}
 $completedDuration=$sample.DiagnosticOldElapsedMs
 Start-Sleep -Milliseconds 100
 $observation=$sample.DiagnosticOldObservedAt
 if($sample.DiagnosticOldResult -ne 1601 -or $observation -isnot [DateTimeOffset] -or
    !$observation.EqualsExact([TestOldMsiReturn]::FixedUtc) -or ![TestOldMsiReturn]::ClockAfterNative -or
    [TestOldMsiReturn]::NativeThread -eq $callerThread -or
    [TestOldMsiReturn]::NativeThread -ne [TestOldMsiReturn]::ClockThread){throw 'completed API observation was not captured on its worker after the return'}
 if($sample.DiagnosticOldStartedAt -ne [TestOldMsiReturn]::FixedUtc.AddSeconds(1) -or
    $null -eq $completedDuration -or $completedDuration -lt 20 -or $sample.DiagnosticOldElapsedMs -ne $completedDuration){
  throw 'completed API observation lacks its worker start and monotonic elapsed time'
 }
 $call=$observeOld.Invoke($sample,@([TestOldMsiReturn]::Native,[TestOldMsiReturn]::FailedClock))
 if(!$call.Wait(3000) -or $sample.DiagnosticOldResult -ne 1601 -or $null -ne $sample.DiagnosticOldObservedAt -or
    $null -ne $sample.DiagnosticOldStartedAt){
  throw 'clock failure changed the result or carried a previous timestamp'
 }
 $call=$observeOld.Invoke($sample,@([TestOldMsiReturn]::Faulted,[TestOldMsiReturn]::Clock))
 try{$null=$call.Wait(3000)}catch [AggregateException]{}
 if(!$call.IsFaulted -or $null -ne $sample.DiagnosticOldResult -or $null -ne $sample.DiagnosticOldObservedAt -or
    $null -ne $sample.DiagnosticOldStartedAt -or $null -ne $sample.DiagnosticOldElapsedMs){
  throw 'faulted native call reported a result or timestamp'
 }
 $kind=$type.GetField('taskKind',$driverFields)
 $observe=$type.GetMethod('ObserveEndOwnerWait',$driverFields)
 $kind.SetValue($sample,'end')
 $observe.Invoke($sample,@([uint32]258))
 if($sample.DiagnosticEndOwnerWait -ne 258){throw 'End nonsignal observation missing'}
 $observe.Invoke($sample,@([uint32]0))
 $observe.Invoke($sample,@([uint32]258))
 if($sample.DiagnosticEndOwnerWait -ne 0){throw 'End signal was lost on a later wait'}
 $kind.SetValue($sample,'abort')
 $observe.Invoke($sample,@([uint32]128))
 if($sample.DiagnosticAbortOwnerWait -ne [uint32]::MaxValue -or $sample.DiagnosticEndOwnerWait -ne 0){
  throw 'abort event state was not bounded and independent'
 }
}
$owner=[EndpointInstallerBridge.Identity]::new(100,1000,('a'*64),'S-1-5-18',$true)
$global:events=[Collections.Generic.List[string]]::new()
$script:InstallerPhaseMetrics=[Collections.Generic.List[object]]::new()
$script:metricsRoot=Split-Path -Parent $PSCommandPath
if($Case -eq 'old-1601-metrics-unavailable'){$script:metricsRoot=Join-Path $script:metricsRoot 'missing-metrics-root'}
$script:metricsBeforeAbort=@()
function Bridge($id,$session,$package,$hash,$op){
 $policy=[EndpointInstallerBridge.Policy]::new($id,$session,$package,$op,$owner,$hash,[byte[]](1..32));$policy.MarkQuiescent()
 if($Case -in @('replacement-recovery','legacy-replacement-recovery') -or ($Case.StartsWith('repair-') -and $op -eq 'install')){$policy.Recovery=$true}
 $peer=[EndpointInstallerBridge.Identity]::new($(if($op -eq 'uninstall'){200}else{201}),2000,$hash,'S-1-5-18',$true)
 $policy.RegisterHelper($peer,'prepare')
 foreach($action in @('begin','complete')){$grant=$policy.Issue($peer,'prepare',$action,('9'*64),$session);$policy.Accept($peer,$grant,$policy.Sign('request',$grant))|Out-Null}
 $channel=[pscustomobject]@{};$channel|Add-Member ScriptMethod Dispose {$global:events.Add('channel-closed')}
 return @{Policy=$policy;Owner=$owner;Channel=$channel;Peers=@();SessionId=$session;TransactionId=$id;
  Capability=@{compound=@{upgrade_id='55555555-5555-4555-8555-555555555555'};package=@{source_revision=('a'*40)}}}
}
$oldHash=if($Case -in @('late-legacy-browser','late-legacy-unknown','legacy-replacement-recovery')){'689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f'}else{'b'*64}
$old=Bridge '11111111-1111-4111-8111-111111111111' '22222222-2222-4222-8222-222222222222' $oldHash ('c'*64) 'uninstall'
$new=Bridge '33333333-3333-4333-8333-333333333333' '44444444-4444-4444-8444-444444444444' ('d'*64) ('e'*64) 'install'
$seed=$null
if($Case -in @('prepared-commit','old-1601-prepared','late-legacy-browser','late-legacy-unknown')){
 $seed=$old
 $seed.Policy.MarkHelperExited(([EndpointInstallerBridge.Identity]::new(200,2000,('c'*64),'S-1-5-18',$true)),0)
 $seed.Policy.SealPreparedRemoval()
 $old=Bridge $seed.TransactionId '66666666-6666-4666-8666-666666666666' $oldHash ('c'*64) 'uninstall'
 $old.Policy.Recovery=$true
 $new.Capability.compound.prepared_old=@{source=@{session_id=$seed.SessionId}}
}
$mode='fresh'
if($Case.StartsWith('repair-')){$mode='repair-successor'}elseif($Case -in @('replacement-recovery','legacy-replacement-recovery')){$mode='replace-foundation'}
if($mode -ne 'fresh'){$new.Capability.recovery=$true;$new.Capability.compound.recovery=@{mode=$mode};$new.Capability.compound.old=@{package=@{package_sha256=('b'*64)}}}
$global:driver=[pscustomobject]@{PendingTask=$null;HasNativeTransaction=$false;DiagnosticOwnerPid=100;
 DiagnosticOldResult=$(if($Case -like 'old-1601*'){1601}elseif($Case -eq 'old-failure'){1603}elseif($Case -eq 'old-reboot'){3010}elseif($Case -in @('commit','new-failure')){0});
 DiagnosticEndResult=$(if($Case -eq 'commit'){0});
 DiagnosticAbortResult=$(if($Case -eq 'old-1601'){0});
 DiagnosticEndOwnerWait=$(if($Case -eq 'commit'){0});
 DiagnosticAbortOwnerWait=$(if($Case -eq 'old-1601'){258})}
$expectedObservedAt='2026-11-28T07:54:09.1580000+00:00'
$expectedStartedAt='2026-11-28T07:53:38.6110000+00:00'
if($Case -like 'old-1601*'){
 $driver|Add-Member NoteProperty DiagnosticOldStartedAt ([DateTimeOffset]::Parse($expectedStartedAt,[Globalization.CultureInfo]::InvariantCulture))
 $driver|Add-Member NoteProperty DiagnosticOldElapsedMs ([double]30547)
}
if($Case -in @('commit','old-1601','old-1601-prepared','old-1601-metrics-unavailable','pump-loss','new-failure')){
 $timestamp=if($Case -ceq 'new-failure'){[DateTimeOffset]::Now.ToOffset([TimeSpan]::FromHours(5))}
  else{[DateTimeOffset]::Parse($expectedObservedAt,[Globalization.CultureInfo]::InvariantCulture)}
 $driver|Add-Member NoteProperty DiagnosticOldObservedAt $timestamp
}
if($Case -ceq 'old-failure'){$driver|Add-Member ScriptProperty DiagnosticOldObservedAt {throw 'timestamp unavailable'}}
$driver|Add-Member ScriptMethod BeginNative {$global:events.Add('begin');$this.HasNativeTransaction=$true}
$driver|Add-Member ScriptMethod StartOldScript {$global:events.Add('old');$this.PendingTask=[Threading.Tasks.Task]::FromResult([uint32]0)}
$driver|Add-Member ScriptMethod CompleteOldScript {$this.PendingTask=$null;return $(if($Case -eq 'old-failure'){1603}elseif($Case -like 'old-1601*'){1601}elseif($Case -eq 'old-reboot'){3010}else{0})}
$driver|Add-Member ScriptMethod StartNewScript {$global:events.Add('new');$this.PendingTask=[Threading.Tasks.Task]::FromResult([uint32]0)}
$driver|Add-Member ScriptMethod CompleteNewScript {$this.PendingTask=$null;return $(if($Case -in @('new-failure','repair-failure')){1603}elseif($Case -eq 'new-reboot'){1641}else{0})}
$driver|Add-Member ScriptMethod StartEnd {param($commit)if(!$commit){throw 'normal path requested rollback'};$global:events.Add('end');$this.PendingTask=[Threading.Tasks.Task]::FromResult([uint32]0)}
$driver|Add-Member ScriptMethod CompleteEnd {$this.PendingTask=$null;if($Case -eq 'end-failure'){return 1603};$this.HasNativeTransaction=$false;return 0}
$driver|Add-Member ScriptMethod DiscardInterruptedCall {$global:events.Add('discard');$this.PendingTask=$null}
$driver|Add-Member ScriptMethod StartAbort {
 $script:metricsBeforeAbort=@(Get-ChildItem -LiteralPath $script:metricsRoot -Filter 'owner-old-msi-result-*.json' -ErrorAction SilentlyContinue |
   ForEach-Object {Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json})
 $global:events.Add('abort');$this.PendingTask=[Threading.Tasks.Task]::FromResult([uint32]0)
}
$driver|Add-Member ScriptMethod CompleteAbort {$this.PendingTask=$null;$this.HasNativeTransaction=$false;return 0}
$driver|Add-Member ScriptMethod Dispose {if($this.HasNativeTransaction -or $null -ne $this.PendingTask){throw 'active native transaction disposed'};$global:events.Add('disposed')}
$driver|Add-Member ScriptMethod PublishCompletion {param($id,$source,$hash)$global:events.Add('published');if($Case -in @('publication-loss','repair-publication-loss')){throw 'RECOVERY_REQUIRED'}}
function New-CompoundNativeDriver {return $global:driver}
function New-InstallerConversation {param($Bridge,$Launched,$Phase,$Native)return @{Bridge=$Bridge}}
function Invoke-CompoundNativePump {if($Case -eq 'pump-loss'){throw 'OWNER_AUTH_FAILED'};$global:events.Add('pump')}
function Invoke-InstallerHelper {param($Bridge,$Phase)$global:events.Add($Phase);if($Phase -eq 'compound-finalize' -and $Case -eq 'finalize-failure'){throw 'PROVENANCE_CONFLICT'};if($Phase -in @('compound-complete','compound-finalize')){
 return @{result='compound-ready';marker=@{upgrade_id=$Bridge.Capability.compound.upgrade_id;new_transaction_id=$Bridge.TransactionId;
 old_package_sha256=$oldHash;new_package_sha256=('d'*64);successor_product_code='{22222222-2222-4222-8222-222222222222}';source_revision=('a'*40);ready_sha256=('f'*64)}}}}
$script:lateRemovalChecks=0
function Get-Process {
 [CmdletBinding()]param()
 $script:lateRemovalChecks++
 if($Case -eq 'late-legacy-unknown'){throw 'unavailable'}
 return [pscustomobject]@{ProcessName='chrome'}
}
$failed=$false
try{Invoke-CompoundFoundationUpgrade -OldBridge $(if($mode -eq 'repair-successor'){$null}else{$old}) -NewBridge $new -PreparedOldBridge $seed -OldMedia $null -NewMedia $null -SuccessorProduct '{22222222-2222-4222-8222-222222222222}' -Mode $mode -StateRoot $script:metricsRoot|Out-Null}catch{$failed=$true;$failure=$_.Exception.Message}
if($Case -in @('commit','prepared-commit')){
 if($failed -or [string]::Join(',',@($events)) -cne 'begin,old,pump,compound-old-returned,new,pump,compound-new-returned,end,pump,compound-finalize,published,disposed'){throw 'combined finalization order differs'}
}elseif($Case -in @('late-legacy-browser','late-legacy-unknown')){
 if(!$failed -or $failure -cne 'OWNED_LEGACY_BROWSER_HOLD' -or $script:lateRemovalChecks -ne 1 -or
    [string]::Join(',',@($events)) -cne 'channel-closed,channel-closed,disposed'){
  throw 'late browser admission must keep recovery ownership without any MSI call'
 }
}elseif($Case -in @('replacement-recovery','legacy-replacement-recovery')){
 if($script:lateRemovalChecks -ne 0){throw 'browser guard intervened in recovery'}
 if($failed -or [string]::Join(',',@($events)) -cne 'begin,old,pump,compound-old-returned,new,pump,compound-new-returned,end,pump,compound-commit,compound-retire,reconcile,finish,compound-complete,published,disposed'){throw 'native/finalization order differs'}
}elseif($Case -eq 'repair-commit'){
 if($failed -or [string]::Join(',',@($events)) -cne 'begin,new,pump,compound-repair-returned,end,pump,compound-repair-commit,compound-retire,reconcile,finish,compound-complete,published,disposed'){throw 'successor-only repair enlisted fictitious old work'}
}elseif($Case -in @('publication-loss','repair-publication-loss')){
 if(!$failed -or !$events.Contains('published') -or $events.Contains('abort') -or !$events.Contains('disposed')){throw 'uncertain publication was rolled back or reported successful'}
}elseif($Case -eq 'finalize-failure'){
 if(!$failed -or !$events.Contains('compound-finalize') -or $events.Contains('published') -or $events.Contains('abort') -or !$events.Contains('disposed')){throw 'failed verification published or fabricated native rollback'}
}else{
 if(!$failed -or $events.Contains('compound-retire') -or $events.Contains('reconcile') -or $events.Contains('finish') -or $events.Contains('compound-complete') -or $events.Contains('compound-finalize')){throw 'failed native work reached finalization'}
 if(!$events.Contains('abort') -or !$events.Contains('disposed')){throw 'native rollback cleanup omitted'}
 if(($Case -like 'old-1601*' -or $Case -in @('old-failure','old-reboot','pump-loss')) -and $events.Contains('new')){throw 'successor ran after failed predecessor'}
}
if($Case -in @('old-1601','old-1601-prepared','old-failure','old-reboot')){
 $expectedOldResult=@{'old-1601'=1601;'old-1601-prepared'=1601;'old-failure'=1603;'old-reboot'=3010}[$Case]
 if($script:metricsBeforeAbort.Count -ne 1 -or $script:metricsBeforeAbort[0].phase -cne 'compound-old-api-failure' -or
   $script:metricsBeforeAbort[0].old_msi_result -ne $expectedOldResult -or $script:metricsBeforeAbort[0].owner_pid -ne 100 -or
   $script:metricsBeforeAbort[0].upgrade_id -cne $new.Capability.compound.upgrade_id -or
   $script:metricsBeforeAbort[0].old_msi_session_id -cne $old.SessionId -or
   $script:metricsBeforeAbort[0].new_msi_session_id -cne $new.SessionId -or
   $script:metricsBeforeAbort[0].PSObject.Properties.Name.Count -ne $(if($Case -like 'old-1601*'){9}else{6})){
  throw 'bounded old API result was not present before abort'
 }
 if($Case -like 'old-1601*' -and ($script:metricsBeforeAbort[0].old_msi_observed_at -cne $expectedObservedAt -or
   $script:metricsBeforeAbort[0].old_msi_started_at -cne $expectedStartedAt -or $script:metricsBeforeAbort[0].old_msi_elapsed_ms -ne 30547)){
  throw 'early record did not retain the original worker interval'
 }
}elseif($script:metricsBeforeAbort.Count -ne 0){throw 'unexpected early diagnostic'}
if($Case -like 'old-1601*' -and $failure -cne 'RECOVERY_REQUIRED'){throw 'diagnostics replaced the original failure'}
if($script:InstallerPhaseMetrics.Count -ne 1){throw 'missing bounded compound diagnostic receipt'}
$metrics=$script:InstallerPhaseMetrics[0]
if($metrics.phase -cne 'compound-native-api' -or $metrics.owner_pid -ne 100){throw 'calling PID missing'}
if($Case -like 'old-1601*' -and ($metrics.old_msi_started_at -cne $expectedStartedAt -or $metrics.old_msi_elapsed_ms -ne 30547)){
 throw 'final record did not retain the original worker interval'
}
if($Case -notlike 'old-1601*' -and ($metrics.ContainsKey('old_msi_started_at') -or $metrics.ContainsKey('old_msi_elapsed_ms'))){
 throw 'unobserved worker acquired an interval'
}
if($Case -in @('commit','old-1601','old-1601-prepared','old-1601-metrics-unavailable')){
 if($metrics.old_msi_observed_at -cne $expectedObservedAt){throw 'final metrics changed the original observation time'}
}elseif($metrics.ContainsKey('old_msi_observed_at')){
 throw 'incomplete or unverified observation acquired a timestamp'
}
if($Case -eq 'old-1601' -and ($metrics.old_msi_result -ne 1601 -or $null -ne $metrics.end_msi_result -or
   $null -ne $metrics.end_owner_event_wait -or $metrics.abort_msi_result -ne 0 -or $metrics.abort_owner_event_wait -ne 258)){
 throw 'the old API failure and rollback observation must remain separate'
}
if($Case -eq 'commit' -and ($metrics.end_msi_result -ne 0 -or $metrics.end_owner_event_wait -ne 0 -or
   $null -ne $metrics.abort_msi_result -or $null -ne $metrics.abort_owner_event_wait)){throw 'commit metric differs'}
Write-Output 'passed'
''',encoding='utf-8')
    result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-File',str(script),str(source),case],capture_output=True,text=True,timeout=25)
    assert result.returncode==0,result.stderr
    expected_stdout = {
        'late-legacy-browser': 'WARNING: LEGACY_BROWSER_ACTIVE_OR_UNCLASSIFIED\npassed',
        'late-legacy-unknown': 'WARNING: LEGACY_BROWSER_STATE_UNKNOWN\npassed',
    }.get(case, 'passed')
    assert result.stdout.strip() == expected_stdout
    early_records = list(tmp_path.glob('owner-old-msi-result-*.json'))
    assert len(early_records) == (1 if case in {'old-1601', 'old-1601-prepared', 'old-failure', 'old-reboot'} else 0)
