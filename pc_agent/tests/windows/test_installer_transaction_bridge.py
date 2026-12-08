"""Execute the actual owner-thread policy with modeled process evidence."""
from pathlib import Path
import os
import struct
import subprocess
from uuid import uuid4
import pytest
from pc_agent.tests.windows.test_installer_fence import native_protected_root


@pytest.mark.skipif(os.name != 'nt', reason='Windows byte-mode named pipe')
def test_pipe_receive_reuses_bytes_from_one_native_read(monkeypatch):
    import pywintypes
    import win32file
    import win32pipe
    import winerror
    from pc_agent.platform.windows.installer_transaction_bridge import PipeTransport

    name = f'EndpointInstaller-test-{uuid4().hex}'
    server = win32pipe.CreateNamedPipe(
        rf'\\.\pipe\{name}', win32pipe.PIPE_ACCESS_DUPLEX,
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
        1, 65536, 65536, 1000, None,
    )
    try:
        client = PipeTransport(name)
        try:
            try:
                win32pipe.ConnectNamedPipe(server, None)
            except pywintypes.error as error:
                if error.winerror != winerror.ERROR_PIPE_CONNECTED:
                    raise
            bodies = (b'{"sequence":1}', b'{"sequence":2}')
            prefetched = b''.join(struct.pack('<I', len(body)) + body for body in bodies)
            assert win32file.WriteFile(server, prefetched) == (0, len(prefetched))
            original_io = client._io
            reads = []

            def count_reads(size, *, writing):
                result = original_io(size, writing=writing)
                if not writing:
                    reads.append(len(result))
                return result

            monkeypatch.setattr(client, '_io', count_reads)
            assert client.receive() == {'sequence': 1}
            assert client.receive() == {'sequence': 2}
            assert reads == [len(prefetched)]
        finally:
            client.close()
    finally:
        server.Close()


@pytest.mark.parametrize('size', [1, 32756], ids=['short', 'maximum'])
def test_pipe_receive_handles_a_fragmented_header_and_body(size):
    from pc_agent.platform.windows.installer_transaction_bridge import PipeTransport

    body = b'{"value":"' + b'a' * size + b'"}'
    frame = struct.pack('<I', len(body)) + body
    fragments = iter((frame[:1], frame[1:3], frame[3:10], frame[10:]))
    client = PipeTransport.__new__(PipeTransport)
    client._received = bytearray()

    def read(size, *, writing):
        assert not writing
        data = next(fragments)
        assert len(data) <= size
        return data

    client._io = read
    assert client.receive() == {'value': 'a' * size}


@pytest.mark.parametrize('length', [0, 32769])
def test_pipe_receive_rejects_invalid_frame_length(length):
    from pc_agent.platform.windows.installer_transaction_bridge import PipeTransport

    client = PipeTransport.__new__(PipeTransport)
    client._received = bytearray()
    frame = iter((struct.pack('<I', length),))
    client._io = lambda size, *, writing: next(frame)
    with pytest.raises(ValueError, match='OWNER_AUTH_FAILED'):
        client.receive()


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell installer finalization')
def test_offline_same_version_repair_arms_only_the_notification_retry(tmp_path):
    source = Path(__file__).resolve().parents[3] / 'packaging/windows/Install-EndpointAgentCanary.ps1'
    script = tmp_path / 'repair-notification.ps1'
    script.write_text(r"""param($Source)
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Installer script does not parse' }
$block = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.TryStatementAst] -and $null -ne $node.Finally -and
        $node.Finally.Extent.Text.Contains('$updateMutex.ReleaseMutex()') -and
        $node.Finally.Extent.Text.Contains('Invoke-InstallationNotification')
}, $true)
if ($null -eq $block) { throw 'Installer notification finalization missing' }
function Invoke-InstallationNotification($HelperPath, $HelperHash, $LaunchDirectory) {
    if ($HelperPath -cne 'helper' -or $HelperHash -cne 'hash' -or $LaunchDirectory -cne 'launch') {
        throw 'Wrong notification input'
    }
    if ($script:delivery -ceq 'exception') { throw 'Transport unavailable' }
    return $script:delivery
}
function Register-InstallationEventRetry($Bridge, [switch]$ExistingOnly, [switch]$RepairExistingTimer) {
    if ($Bridge.HelperPath -cne 'helper' -or $Bridge.HelperHash -cne 'hash' -or
        $Bridge.LaunchDirectory -cne 'launch') { throw 'Wrong retry input' }
    if ($ExistingOnly -and $RepairExistingTimer) { return $false }
    if ($ExistingOnly -or $RepairExistingTimer) { throw 'Unexpected fallback switches' }
    $script:registrations++
}
$transactionOwned = $true
$updateMutex = [pscustomobject]@{}
$updateMutex | Add-Member ScriptMethod ReleaseMutex {}
$updateMutex | Add-Member ScriptMethod Dispose {}
$body = $block.Finally.Extent.Text
$finalize = [scriptblock]::Create($body.Substring(1, $body.Length - 2))
$installationNotification = @{HelperPath='helper'; HelperHash='hash'; LaunchDirectory='launch'}
$installationNotificationRetry = $true
$script:registrations = 0
foreach ($script:delivery in 'pending','exception','delivered') {
    & $finalize
}
if ($script:registrations -ne 2) { throw "Expected two repair retries, observed $script:registrations" }
$installationNotificationRetry = $false
$script:delivery = 'pending'
& $finalize
if ($script:registrations -ne 2) { throw 'Unexpected registration for a non-repair path' }
""", encoding='utf-8')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(script), str(source)],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell staged cleanup')
@pytest.mark.parametrize('route', ['direct', 'scheduled', 'accepted'])
def test_staged_cleanup_uses_live_owner_session_after_trial(tmp_path, route):
    source = Path(__file__).resolve().parents[3] / 'packaging/windows/Install-EndpointAgentCanary.ps1'
    script = tmp_path / 'staged-terminal-cleanup.ps1'
    script.write_text(r"""param($Source, $Route)
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Installer script does not parse' }
foreach ($name in 'Complete-StagedTerminalCleanup','Invoke-StagedRecovery') {
    $function = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $true)
    Invoke-Expression $function.Extent.Text
}
$direct = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.IfStatementAst] -and
        $node.Clauses[0].Item1.Extent.Text -ceq '$stagedOnline -and $nativeExit -in @(0,67)'
}, $true)
$manifest = @{package_sha256=('a'*64)}
$helperPath = 'helper'
$helperHash = 'b'*64
$installerStateRoot = 'state'
$operation = '0e9b9acb-c298-4ae6-a8a0-2e3fb1f36942'
$previousServiceStates = @{EndpointAgent='Running'; EndpointAgentUpdater='Stopped'; EndpointBrowserPolicy='Running'}
$trialBridge = @{Owner='trial-owner'; TransactionId=$operation; HelperPath=$helperPath; HelperHash=$helperHash;
    Capability=@{package=$manifest}; Policy=@{Alive=$true}}
$trialBridge.Policy | Add-Member ScriptMethod MarkQuiescent {}
$trialBridge.Policy | Add-Member ScriptMethod AuthorizeStagedRecovery {}
$script:fresh = $null
$script:disposed = 0
$script:retry = 0
$script:restored = 0
Add-Type 'namespace EndpointInstallerBridge { public static class NativeTransaction { public static object EstablishSettlement(object owner) { return owner; } } }'
function New-InstallerBridge($Manifest, $HelperPath, $HelperHash, $StateRoot, $ServiceStates, $Intent, $TransactionId) {
    if ($TransactionId -cne $operation -or $Intent -cne 'install' -or
        $Manifest.package_sha256 -cne ('a'*64) -or $HelperPath -cne 'helper' -or $HelperHash -cne ('b'*64) -or
        $StateRoot -cne 'state' -or $ServiceStates.EndpointAgent -cne 'Running') { throw 'wrong rollback binding' }
    if ($script:fresh) { throw 'multiple cleanup sessions' }
    $policy = @{Alive=$true}
    $policy | Add-Member ScriptMethod OwnerLost { $this.Alive = $false }
    $handle = [pscustomobject]@{}
    $handle | Add-Member ScriptMethod Dispose { $script:disposed++ }
    $script:fresh = @{TransactionId=$TransactionId; Policy=$policy; Channel=$handle; Owner=$handle; Peers=@($handle)}
    return $script:fresh
}
function Start-ManagedEndpointAgent {}
function Start-VerifiedBrowserPolicy {}
function Invoke-InstallerHelper($Bridge, $Phase) {
    if ($Phase -ceq 'inspect-staged-recovery') {
        return @{operation_id=$operation; service_states=$previousServiceStates; old_release='old-release'}
    }
    if ($Phase -ceq 'recover-staged-owner') { return @{operation_id=$operation; action='trial-required'} }
    if ($Phase -cne 'restore-staged-companions') { throw "unexpected phase $Phase" }
    if (!$Bridge.Policy.Alive) { throw 'revoked trial session reused' }
    $script:restored++
    return @{users='not-required'; services=@{EndpointAgent='running'; EndpointBrowserPolicy='running'}}
}
function Remove-StagedRecoveryTask($Bridge, $StateRoot) {
    if (!$Bridge.Policy.Alive -or $Bridge.TransactionId -cne $operation -or $StateRoot -cne 'state') {
        throw 'invalid cleanup session'
    }
    $script:retry++
}
function ConvertTo-StagedServiceStates($Value) { return $Value }
function Get-ManagedAgentServiceStates { return @{} }
function Stop-ManagedAgentServices($PreviousStates, $StoppedBySetup) {}
function Invoke-StagedHealthTrial($Bridge, $InstallRoot) {
    $Bridge.Policy.Alive = $false
    return 'rollback'
}
function Invoke-StagedFoundationRollback { return 'rolled-back' }
if ($Route -ceq 'scheduled') {
    $nativeExit = Invoke-StagedRecovery $trialBridge $manifest $helperPath $helperHash $installerStateRoot 'cache' $operation 'root' 'media'
    if ($nativeExit -ne 67) { throw 'wrong recovery exit' }
} else {
    $stagedOnline = $true
    $nativeExit = if ($Route -ceq 'accepted') { 0 } else { 67 }
    $trialBridge.Policy.Alive = $nativeExit -eq 0
    Invoke-Expression $direct.Extent.Text
}
if ($script:restored -ne 1 -or $script:retry -ne 1) { throw 'staged cleanup was incomplete' }
if ($Route -ceq 'accepted') {
    if ($script:fresh -or $script:disposed -ne 0) { throw 'accepted path changed owner session' }
} elseif (!$script:fresh -or $script:fresh.Policy.Alive -or $script:disposed -ne 3) {
    throw 'rollback cleanup did not retire the new session'
}
""", encoding='utf-8')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(script), str(source), route],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('phase,native,minutes,allowed',[
    ('prepare',False,31,True),('prepare',False,120,True),
    ('prepare',False,121,True),('prepare',False,239,True),
    ('prepare',False,240,True),('prepare',False,241,False),
    ('inspect',False,31,False),
    ('reconcile',False,31,True),('reconcile',False,120,True),
    ('reconcile',False,121,False),('finish',False,31,False),
    ('prepare',True,31,False),('reconcile',True,31,False),
    ('msi-executing',True,30,True),('msi-executing',True,31,False),
])
def test_retention_copy_phases_have_bounded_time_without_extending_native_msi(
    tmp_path,phase,native,minutes,allowed,
):
    import shutil
    powershell=shutil.which('powershell.exe') or shutil.which('pwsh')
    if powershell is None:pytest.skip('PowerShell deadline policy')
    source=Path(__file__).resolve().parents[3]/'packaging/windows/Install-EndpointAgentCanary.ps1'
    script=tmp_path/'installer-phase-deadline.ps1'
    script.write_text(r'''param($Source,$Phase,$Native,[double]$Minutes,$Allowed)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-InstallerPumpDeadline'},$true)
if(!$node){throw 'PHASE_DEADLINE_POLICY_MISSING'}
Invoke-Expression $node.Extent.Text
$accepted=$true
try{Assert-InstallerPumpDeadline -Elapsed ([TimeSpan]::FromMinutes($Minutes)) -Phase $Phase -Msi ($Native -eq 'true')}
catch{if($_.Exception.Message -ne 'RECOVERY_REQUIRED'){throw};$accepted=$false}
if($accepted -ne ($Allowed -eq 'true')){throw 'PHASE_DEADLINE_BEHAVIOR'}
# The actual owner loop must keep invoking the bound and live conversation.
$pump=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-InstallerOwnerPump'},$true)
if(!$pump.Extent.Text.Contains('Assert-InstallerPumpDeadline -Elapsed $timer.Elapsed -Phase $Phase -Msi ([bool]$Msi)') -or !$pump.Extent.Text.Contains('Invoke-InstallerConversationStep -State $conversation')){throw 'DEADLINE_OR_OWNER_CHECK_NOT_CONNECTED'}
Write-Output 'passed'
''',encoding='utf-8')
    result=subprocess.run([powershell,'-NoProfile','-NonInteractive','-File',str(script),
        str(source),phase,str(native).lower(),str(minutes),str(allowed).lower()],
        capture_output=True,text=True,timeout=15)
    assert result.returncode==0,result.stderr
    assert result.stdout.strip()=='passed'


@pytest.mark.skipif(os.name != "nt", reason="compiled bridge uses Windows ACL, named-pipe and MSI native APIs")
@pytest.mark.parametrize('case', ['direct','msi-order','once','owner-loss','identity','read-only','quiescence','sessions','uninstall-finalization','reboot'])
def test_installer_owner_policy(tmp_path,case):
    source=Path(__file__).resolve().parents[3]/'packaging/windows/Install-EndpointAgentCanary.ps1'
    script=tmp_path/'bridge-policy.ps1'
    script.write_text(r'''param($Source,$Case)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'parse failure'}
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Initialize-InstallerBridgeTypes'},$true)
if($null -eq $node){throw 'owner policy missing'}
Invoke-Expression $node.Extent.Text
Initialize-InstallerBridgeTypes
function Identity($Id,$Created,$Hash,$Elevated=$true,$Sid='S-1-5-21-1'){return [EndpointInstallerBridge.Identity]::new($Id,$Created,$Hash,$Sid,$Elevated)}
function Reject([scriptblock]$Action){$failed=$false;try{& $Action | Out-Null}catch{$failed=$true};if(-not $failed){throw 'unsafe operation accepted'}}
function Admit($Peer,$Phase,$Action='begin'){
 $challenge=$session.Issue($Peer,$Phase,$Action,('e'*64),$session.SessionId)
 $session.Accept($Peer,$challenge,$session.Sign('request',$challenge)) | Out-Null
}
$owner=Identity 100 1000 ('a'*64)
$helper=Identity 200 2000 ('b'*64)
$session=[EndpointInstallerBridge.Policy]::new('11111111-1111-4111-8111-111111111111','33333333-3333-4333-8333-333333333333',('c'*64),'install',$owner,('b'*64),[byte[]](1..32))
if($Case -ne 'quiescence'){$session.MarkQuiescent()}
switch($Case){
 'reboot'{
  $prepared=Identity 199 1999 ('b'*64);$session.RegisterHelper($prepared,'prepare');Admit $prepared 'prepare';Admit $prepared 'prepare' 'complete'
  $session.RegisterMsi((Identity 300 3000 ('d'*64)),'install')
  Admit $helper 'msi-preflight';Admit $helper 'msi-preflight' 'complete'
  $enter=Identity 201 2001 ('b'*64) $true 'S-1-5-18';Admit $enter 'msi-enter';Admit $enter 'msi-enter' 'complete'
  $config=Identity 202 2002 ('b'*64) $true 'S-1-5-18';Admit $config 'foundation-config';Admit $config 'foundation-config' 'complete'
  $commit=Identity 203 2003 ('b'*64) $true 'S-1-5-18';Admit $commit 'msi-complete';Admit $commit 'msi-complete' 'complete'
  foreach($code in @(3010,1641)){
   $session.MarkMsiExited($code)
   Reject {$session.RegisterHelper((Identity 204 2004 ('b'*64)),'reconcile')}
   Reject {$session.RegisterHelper((Identity 205 2005 ('b'*64)),'finish')}
  }
 }
 'uninstall-finalization'{
  $session=[EndpointInstallerBridge.Policy]::new('11111111-1111-4111-8111-111111111111','33333333-3333-4333-8333-333333333333',('c'*64),'uninstall',$owner,('b'*64),[byte[]](1..32))
  $session.Recovery=$true;$session.UninstallFinalization=$true;$session.MarkQuiescent()
  Reject {$session.RegisterHelper($helper,'reconcile')}
  $prepared=Identity 199 1999 ('b'*64);$session.RegisterHelper($prepared,'prepare');Admit $prepared 'prepare';Admit $prepared 'prepare' 'complete'
  $session.RegisterMsi((Identity 300 3000 ('d'*64)),'uninstall')
  Reject {Admit $helper 'uninstall-finalize-enter'}
  Admit $helper 'uninstall-finalize-preflight';Admit $helper 'uninstall-finalize-preflight' 'complete'
  $enter=Identity 201 2001 ('b'*64) $true 'S-1-5-18'
  Reject {Admit $enter 'foundation-config'}
  Admit $enter 'uninstall-finalize-enter';Admit $enter 'uninstall-finalize-enter' 'mutation';Admit $enter 'uninstall-finalize-enter' 'complete'
  Reject {$session.RegisterHelper((Identity 204 2004 ('b'*64)),'reconcile')}
  $commit=Identity 202 2002 ('b'*64) $true 'S-1-5-18'
  Admit $commit 'uninstall-finalize-complete';Admit $commit 'uninstall-finalize-complete' 'complete'
  Reject {$session.RegisterHelper((Identity 204 2004 ('b'*64)),'reconcile')}
  $session.MarkMsiExited(0)
  $session.RegisterHelper((Identity 204 2004 ('b'*64)),'reconcile')
 }
 'sessions'{
  $session.RegisterHelper($helper,'inspect')
  Reject {$session.Issue($helper,'inspect','begin',('e'*64),'22222222-2222-4222-8222-222222222222')}
  if($session.SessionId -ne '33333333-3333-4333-8333-333333333333'){throw 'session identity missing'}
  $old=[EndpointInstallerBridge.Policy]::new($session.TransactionId,'22222222-2222-4222-8222-222222222222',('c'*64),'install',$owner,('b'*64),[byte[]](1..32))
  $old.RegisterHelper($helper,'inspect')
  $oldChallenge=$old.Issue($helper,'inspect','begin',('e'*64),$old.SessionId)
  $fresh=$session.Issue($helper,'inspect','begin',('e'*64),$session.SessionId)
  Reject {$session.Accept($helper,$fresh,$old.Sign('request',$oldChallenge))}
  $directory=Split-Path -Parent $MyInvocation.MyCommand.Path
  $oldPath=Join-Path $directory ($old.SessionId+'.json')
  $freshPath=Join-Path $directory ($session.SessionId+'.json')
  [EndpointInstallerBridge.PackageHelper]::WriteCapability($oldPath,[Text.Encoding]::ASCII.GetBytes('old-session'))
  [EndpointInstallerBridge.PackageHelper]::WriteCapability($freshPath,[Text.Encoding]::ASCII.GetBytes('fresh-session'))
  Reject {[EndpointInstallerBridge.PackageHelper]::WriteCapability($oldPath,[Text.Encoding]::ASCII.GetBytes('replacement'))}
  if([IO.File]::ReadAllText($oldPath) -cne 'old-session' -or [IO.File]::ReadAllText($freshPath) -cne 'fresh-session'){throw 'capability was overwritten'}
 }
 'quiescence'{
  Reject {$session.RegisterHelper($helper,'prepare')}
  Reject {$session.RegisterMsi((Identity 300 3000 ('d'*64)),'install')}
  $session.RegisterHelper($helper,'inspect');Admit $helper 'inspect';Admit $helper 'inspect' 'complete'
  Reject {$session.RegisterHelper((Identity 201 2001 ('b'*64)),'prepare')}
  $session.MarkQuiescent()
  $next=Identity 202 2002 ('b'*64)
  $session.RegisterHelper($next,'prepare');Admit $next 'prepare'
 }
 'direct'{
  Reject {$session.Issue($helper,'prepare','begin',('e'*64),$session.SessionId)}
  $session.RegisterHelper($helper,'inspect');Admit $helper 'inspect'
  Reject {$session.Issue($helper,'prepare','begin',('e'*64),$session.SessionId)}
  Admit $helper 'inspect' 'complete'
  if(-not $session.AllHelpersComplete){throw 'completion not recorded'}
 }
 'msi-order'{
  Reject {$session.Issue($helper,'msi-enter','begin',('e'*64),$session.SessionId)}
  Reject {$session.RegisterMsi((Identity 300 3000 ('d'*64)),'install')}
  $prepared=Identity 199 1999 ('b'*64);$session.RegisterHelper($prepared,'prepare');Admit $prepared 'prepare';Admit $prepared 'prepare' 'complete'
  $session.RegisterMsi((Identity 300 3000 ('d'*64)),'install')
  Reject {$session.Issue($helper,'msi-enter','begin',('e'*64),$session.SessionId)}
  Admit $helper 'msi-preflight';Admit $helper 'msi-preflight' 'complete'
  $wrong=Identity 209 2009 ('b'*64)
  Reject {Admit $wrong 'msi-enter'}
  $next=Identity 201 2001 ('b'*64) $true 'S-1-5-18'
  Admit $next 'msi-enter'
  if(-not $session.NativeEntered){throw 'entry not recorded'}
  $session.MarkMsiExited(1618)
  Reject {$session.Issue($next,'msi-enter','mutation',('e'*64),$session.SessionId)}
 }
 'once'{
  $session.RegisterHelper($helper,'prepare')
  $challenge=$session.Issue($helper,'prepare','begin',('e'*64),$session.SessionId)
  $signature=$session.Sign('request',$challenge)
  $session.Accept($helper,$challenge,$signature) | Out-Null
  Reject {$session.Accept($helper,$challenge,$signature)}
 }
 'owner-loss'{
  $session.RegisterHelper($helper,'prepare');Admit $helper 'prepare'
  $session.OwnerLost()
  Reject {$session.Issue($helper,'prepare','mutation',('e'*64),$session.SessionId)}
  if($session.AllHelpersComplete){throw 'lost operation claimed complete'}
 }
 'identity'{
  $session.RegisterHelper($helper,'prepare')
  $challenge=$session.Issue($helper,'prepare','begin',('e'*64),$session.SessionId)
  Reject {$session.Accept((Identity 200 2001 ('b'*64)),$challenge,$session.Sign('request',$challenge))}
 }
 'read-only'{
  $session.RegisterHelper($helper,'inspect');Admit $helper 'inspect'
  Reject {$session.Issue($helper,'inspect','mutation',('e'*64),$session.SessionId)}
  Reject {$session.RegisterHelper((Identity 201 2001 ('b'*64)),'reconcile')}
 }
}
Write-Output 'passed'
''',encoding='utf-8')
    result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
        '-File',str(script),str(source),case],capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stderr
    assert result.stdout.strip()=='passed'


@pytest.mark.parametrize('phase,operation,result', [
    ('prepare', 'install', {'result': 'handoff'}),
    ('retry-observer-cleanup', 'uninstall', {
        'result': 'observer-cleanup-retried',
        'transaction_id': '11111111-1111-4111-8111-111111111111',
        'observer_cleanup': 'removed',
        'support_cleanup': 'incomplete',
    }),
])
def test_client_binds_each_mutation_and_completion_to_fresh_owner_challenge(phase, operation, result):
    import hashlib
    import hmac
    import json
    from types import SimpleNamespace
    from pc_agent.platform.windows.installer_transaction_bridge import BridgeClient
    cap={'session_id':'33333333-3333-4333-8333-333333333333','transaction_id':'11111111-1111-4111-8111-111111111111','secret':'11'*32,
        'operation':operation,'package':{'package_sha256':'c'*64}}
    identity=SimpleNamespace(value={'pid':200,'created':2000},assert_alive=lambda:None)
    class Transport:
        def __init__(self): self.sequence=0;self.actions=[];self.response=None
        def sign(self,prefix):
            return hmac.new(bytes.fromhex(cap['secret']),(prefix+'|'+self.transcript).encode(),'sha256').hexdigest()
        def send(self,value):
            if 'phase' in value:
                self.sequence+=1;self.actions.append(value['action'])
                if value['action']=='complete':
                    assert json.loads(bytes.fromhex(value['payload']))==result
                self.transcript='|'.join(map(str,('1',cap['transaction_id'],cap['session_id'],'c'*64,operation,phase,value['action'],
                    self.sequence,200,2000,'d'*64,hashlib.sha256(bytes.fromhex(value['payload'])).hexdigest())))
                self.response={'sequence':self.sequence,'nonce':'d'*64,'proof':self.sign('owner')}
            elif 'proof' in value:
                assert value['proof']==self.sign('request')
                self.response={'sequence':self.sequence,'proof':self.sign('grant')}
            else: assert value=={'received':self.sequence}
        def receive(self): return self.response
    transport=Transport()
    client=BridgeClient(cap,phase,transport,identity,identity)
    client.request('begin');client.checkpoint();client.checkpoint();client.request('complete',result)
    assert transport.actions==['begin','mutation','mutation','complete']
    with pytest.raises(ValueError): client.checkpoint()


def test_client_stops_before_sending_when_owner_has_exited():
    from types import SimpleNamespace
    from pc_agent.platform.windows.installer_transaction_bridge import BridgeClient
    def lost(): raise ValueError('OWNER_AUTH_FAILED')
    calls=[]
    client=BridgeClient({'secret':'11'*32},'prepare',SimpleNamespace(send=calls.append),None,SimpleNamespace(assert_alive=lost))
    with pytest.raises(ValueError,match='OWNER_AUTH_FAILED'): client.request('begin')
    assert calls==[]


@pytest.mark.parametrize('operation,states,valid',[
    ('install',(2,3,2,3),True),('install',(3,3,2,3),True),
    ('install',(3,3,3,2),False),('retire-initial-runtime',(3,3,3,2),True),
    ('retire-initial-runtime',(3,2,3,2),False),('retire-initial-runtime',(3,3,2,2),False),
    ('retire-initial-runtime',(3,-1,3,2),False),
    ('uninstall',(3,2,3,2),True),('uninstall',(3,3,3,2),False),
])
def test_native_feature_plan_matches_owner_operation(operation,states,valid):
    from pc_agent.platform.windows.installer_transaction_bridge import validate_feature_plan
    if valid: validate_feature_plan(operation,states,rollback_disabled='')
    else:
        with pytest.raises(ValueError): validate_feature_plan(operation,states,rollback_disabled='')


def test_rollback_disabled_policy_rejects_before_any_mutation():
    from pc_agent.platform.windows.installer_transaction_bridge import validate_feature_plan
    with pytest.raises(ValueError): validate_feature_plan('install',(2,3,2,3),rollback_disabled='1')


@pytest.mark.parametrize('operation,recovery,states,valid',[
    ('install',True,(3,5,3,5),True),('install',True,(3,3,3,5),True),
    ('install',False,(3,5,3,5),False),('install',True,(2,5,3,5),False),
    ('install',True,(3,5,1,5),False),('install',True,(3,5,4,5),False),
    ('install',True,(5,5,3,5),False),('install',True,(3,4,3,5),False),
    ('uninstall',True,(3,5,3,5),False),('retire-initial-runtime',True,(3,5,3,2),False)])
def test_reinstall_default_requires_recovery_of_each_local_feature(operation,recovery,states,valid):
    from pc_agent.platform.windows.installer_transaction_bridge import validate_feature_plan
    if valid:
        validate_feature_plan(operation,states,rollback_disabled='',recovery=recovery)
    else:
        with pytest.raises(ValueError):
            validate_feature_plan(operation,states,rollback_disabled='',recovery=recovery)


@pytest.mark.parametrize('states,service_state,startup,live_startup,same_package,valid', [
    ((3, 5, 3, 3), 'absent', None, None, True, True),
    ((3, 5, 3, 3), 'stopped', {'start_type': 3}, {'start_type': 4}, True, False),
    ((3, 5, 3, 3), 'absent', {'start_type': 3}, {'start_type': 4}, True, False),
    ((3, 5, 3, 3), 'absent', None, {'start_type': 4}, True, False),
    ((3, 5, 3, 3), 'absent', None, None, False, False),
    ((3, 5, 3, 5), 'absent', None, None, True, False),
    ((2, 5, 3, 3), 'absent', None, None, True, False),
])
def test_preflight_limits_normal_reinstall_to_the_missing_service_of_the_installed_foundation(
        monkeypatch, tmp_path, states, service_state, startup, live_startup, same_package, valid):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from pc_agent.platform.windows import (
        installation_provenance, installer_data_security, installer_fence,
        installer_transaction_bridge as bridge, legacy_foundation_upgrade, msi_inventory,
    )

    package = {'package_sha256': 'a' * 64}
    cap = {'transaction_id': 'transaction', 'operation': 'install', 'recovery': False,
           'package': package, 'selected': 'selected', 'previous': None,
           'service_states': {'EndpointAgent': service_state, 'EndpointAgentUpdater': 'stopped'}}
    paths = SimpleNamespace(install_root=tmp_path / 'agent')
    expected = SimpleNamespace(
        package=SimpleNamespace(sha256='a' * 64, product_code='product',
                                package_code='package', version='3.2.216'),
        identity=SimpleNamespace(source_revision='source'),
    )
    fence = bridge._public_fence(expected, cap, {'EndpointAgent': startup, 'EndpointAgentUpdater': None})
    fence['phase'] = 'msi-starting'
    checked = []
    monkeypatch.setattr(msi_inventory, 'read_expected_package', lambda *_: expected)
    monkeypatch.setattr(installer_fence, 'read_fence', lambda *_: fence)
    monkeypatch.setattr(installation_provenance, 'verified_foundation_release',
                        lambda *_: package if same_package else {'package_sha256': 'b' * 64})
    monkeypatch.setattr(legacy_foundation_upgrade, 'verify_native_preflight', lambda *_, **__: None)
    monkeypatch.setattr(bridge, '_matching_inspection', lambda *_, **__: None)
    services = SimpleNamespace(assert_quarantined=lambda: None, snapshot=lambda: {'EndpointAgent': live_startup})
    monkeypatch.setattr(bridge, 'InstallerServices', lambda *_: nullcontext(services))
    monkeypatch.setattr(installer_data_security, 'before_native', lambda *_: checked.append('native'))
    client = SimpleNamespace(phase='msi-preflight', capability=cap)

    if valid:
        assert bridge._execute_authorized_phase(client, paths, feature_states=states, complete=False) == {}
        assert checked == ['native']
    else:
        with pytest.raises(ValueError, match='OWNER_AUTH_FAILED'):
            bridge._execute_authorized_phase(client, paths, feature_states=states, complete=False)
        assert checked == []


@pytest.mark.parametrize('operation,recovery,states,valid',[
    ('uninstall',True,(-1,-1,-1,-1),True),('uninstall',True,(-1,2,-1,2),True),
    ('uninstall',False,(-1,2,-1,2),False),('install',True,(-1,2,-1,2),False),
    ('uninstall',True,(-1,3,-1,2),False),('uninstall',True,(3,2,-1,2),False)])
def test_absent_uninstall_feature_plan_is_only_a_disabled_recovery_branch(operation,recovery,states,valid):
    from pc_agent.platform.windows.installer_transaction_bridge import validate_feature_plan
    if valid: validate_feature_plan(operation,states,rollback_disabled='',recovery=recovery,finalization=True)
    else:
        with pytest.raises(ValueError): validate_feature_plan(operation,states,rollback_disabled='',recovery=recovery,finalization=True)


@pytest.mark.parametrize('wait_mode', ['sleep', 'event'])
def test_local_transport_completes_bounded_request_on_owner_thread(tmp_path, wait_mode):
    import os
    import time
    import uuid
    if os.name!='nt': pytest.skip('Windows local pipe transport')
    from pc_agent.platform.windows.installer_transaction_bridge import PipeTransport
    source=Path(__file__).resolve().parents[3]/'packaging/windows/Install-EndpointAgentCanary.ps1'
    script=tmp_path/'pipe-owner.ps1'
    ready=tmp_path/'ready'
    pipe='EndpointInstaller-'+str(uuid.uuid4())+'-'+uuid.uuid4().hex
    script.write_text(r'''param($Source,$Pipe,$Ready,$WaitMode)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Initialize-InstallerBridgeTypes'},$true)
Invoke-Expression $node.Extent.Text
Initialize-InstallerBridgeTypes
$ownerThread=[Threading.Thread]::CurrentThread.ManagedThreadId
$channel=[EndpointInstallerBridge.Channel]::new($Pipe)
try {
 [IO.File]::WriteAllText($Ready,'ready')
 $timer=[Diagnostics.Stopwatch]::StartNew()
 do {
  if($timer.Elapsed.TotalSeconds -gt 10){throw 'bounded receive timeout'}
  $packet=$channel.Poll()
  if($null -eq $packet){if($WaitMode -eq 'event'){$channel.WaitForActivity(10)}else{Start-Sleep -Milliseconds 1}}
 } while($null -eq $packet)
 if([Threading.Thread]::CurrentThread.ManagedThreadId -ne $ownerThread){throw 'owner thread changed'}
 $value=[Text.Encoding]::ASCII.GetString($packet) | ConvertFrom-Json
 if($value.phase -ne 'inspect'){throw 'unexpected request'}
 $channel.Send([Text.Encoding]::ASCII.GetBytes('{"accepted":true}'))
 do {
  if($timer.Elapsed.TotalSeconds -gt 10){throw 'bounded acknowledgement timeout'}
  $ack=$channel.Poll()
  if($null -eq $ack){if($WaitMode -eq 'event'){$channel.WaitForActivity(10)}else{Start-Sleep -Milliseconds 1}}
 } while($null -eq $ack)
 if([Text.Encoding]::ASCII.GetString($ack) -ne '{"received":true}'){throw 'acknowledgement mismatch'}
 $channel.Disconnect()
} finally {$channel.Dispose()}
''',encoding='utf-8')
    log=tmp_path/'pipe-owner.log'
    with log.open('w') as output:
        process=subprocess.Popen(['powershell.exe','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
            '-File',str(script),str(source),pipe,str(ready),wait_mode],stdout=output,stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            deadline=time.monotonic()+10
            while not ready.exists() and process.poll() is None and time.monotonic()<deadline: time.sleep(.02)
            assert ready.exists(),log.read_text()
            client=PipeTransport(pipe)
            try:
                client.send({'phase':'inspect'})
                assert client.receive()=={'accepted':True}
                client.send({'received':True})
            finally: client.close()
            assert process.wait(timeout=15)==0,log.read_text()
        finally:
            if process.poll() is None:
                process.terminate();process.wait(timeout=5)


@pytest.mark.skipif(os.name != "nt", reason="native ProgramFiles ACL and process creation contract")
def test_helper_launch_uses_protected_directory_and_explicit_process_configuration(tmp_path,native_protected_root):
    source=Path(__file__).resolve().parents[3]/'packaging/windows/Install-EndpointAgentCanary.ps1'
    script=tmp_path/'launch-configuration.ps1'
    directory=native_protected_root/'owned-transaction'
    script.write_text(r'''param($Source,$Directory)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Initialize-InstallerBridgeTypes'},$true)
Invoke-Expression $node.Extent.Text
Initialize-InstallerBridgeTypes
[EndpointInstallerBridge.LaunchDirectory]::Create($Directory)
[EndpointInstallerBridge.LaunchDirectory]::Validate($Directory)
$info=[EndpointInstallerBridge.LaunchDirectory]::StartInfo('C:\Program Files\Endpoint\helper.exe','--installer-phase inspect --installer-session 11111111-1111-4111-8111-111111111111',$Directory)
if($info.UseShellExecute -or -not $info.CreateNoWindow -or $info.WorkingDirectory -cne $Directory -or $info.EnvironmentVariables['TEMP'] -cne $Directory -or $info.EnvironmentVariables['TMP'] -cne $Directory){throw 'launch configuration mismatch'}
$acl=[IO.Directory]::GetAccessControl($Directory)
if(-not $acl.AreAccessRulesProtected){throw 'inherited DACL'}
$sids=@($acl.Access | ForEach-Object {$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value} | Sort-Object)
if([string]::Join('|',$sids) -ne 'S-1-5-18|S-1-5-32-544'){throw 'unexpected readers'}
$failed=$false;try{[EndpointInstallerBridge.LaunchDirectory]::Create($Directory)}catch{$failed=$true}
if(-not $failed){throw 'existing launch directory replaced'}
Write-Output 'passed'
''',encoding='utf-8')
    result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
        '-File',str(script),str(source),str(directory)],capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stderr
    assert result.stdout.strip()=='passed'


@pytest.mark.skipif(os.name != 'nt', reason='actual overlapped Windows named pipe cancellation')
def test_real_pipe_read_timeout_cancels_pending_io_without_missing_api(monkeypatch):
    import pywintypes, win32event, win32file, win32pipe
    from uuid import uuid4
    from pc_agent.platform.windows.installer_transaction_bridge import PipeTransport
    name = 'EndpointInstaller-TestTimeout-' + uuid4().hex
    server = win32pipe.CreateNamedPipe('\\\\.\\pipe\\' + name,
        win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED,
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
        1, 32768, 32768, 5000, None)
    connection = pywintypes.OVERLAPPED(); connection.hEvent = win32event.CreateEvent(None, True, False, None)
    client = None
    try:
        win32pipe.ConnectNamedPipe(server, connection)
        client = PipeTransport(name)
        assert win32event.WaitForSingleObject(connection.hEvent, 5000) == win32event.WAIT_OBJECT_0
        original = win32event.WaitForSingleObject
        monkeypatch.setattr(win32event, 'WaitForSingleObject',
            lambda event, ms: win32event.WAIT_TIMEOUT if ms == 30000 else original(event, ms))
        with pytest.raises(ValueError, match='OWNER_AUTH_FAILED'):
            client._io(1, writing=False)
    finally:
        if client is not None: client.close()
        server.Close(); connection.hEvent.Close()
