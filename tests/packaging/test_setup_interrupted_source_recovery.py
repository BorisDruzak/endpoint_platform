"""Verify the observer reports a protected interrupted MSI source restoration."""
import hashlib
import json
import os
import subprocess

import pytest

from endpoint_contracts.setup_updates import SetupProgressV1
from tests.packaging.test_setup_target_recovery import OPERATION, SCRIPT, canonical


ASSIGNMENT = '33333333-3333-4333-8333-333333333333'
ATTEMPT = '44444444-4444-4444-8444-444444444444'
NATIVE_ATTEMPT = '55555555-5555-4555-8555-555555555555'
DEVICE = '66666666-6666-4666-8666-666666666666'
COMPOUND = '77777777-7777-4777-8777-777777777777'
OLD_TRANSACTION = '88888888-8888-4888-8888-888888888888'


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell observer')
@pytest.mark.parametrize('fault', [
    'none', 'receipt_changed', 'missing_mirror', 'wrong_attempt', 'wrong_assignment',
    'wrong_setup', 'wrong_fence', 'live_fence', 'selector_changed', 'no_sensor',
    'changed_after_soak', 'old_switch', 'previous_selector_changed',
])
def test_interrupted_source_report_preserves_unknown_msi_outcome(tmp_path, fault):
    def write(path, value):
        leaf = tmp_path / path
        leaf.parent.mkdir(parents=True, exist_ok=True)
        leaf.write_bytes(canonical(value))

    def digest(value):
        return hashlib.sha256(canonical(value)).hexdigest()

    source = dict(version='3.2.196', source_revision='a' * 40, package_sha256='b' * 64,
                  product_code='{11111111-1111-4111-8111-111111111111}')
    target = dict(version='3.2.290', source_revision='c' * 40, package_sha256='d' * 64,
                  product_code='{22222222-2222-4222-8222-222222222222}')
    selected = canonical(dict(version=source['version']))
    previous = canonical(dict(version='3.2.192'))
    binding = dict(operation_id=OPERATION, old_release=source, new_release=target,
                   selected_before=selected.hex(), previous_before=previous.hex(),
                   selected_tree_sha256_before='8' * 64, previous_tree_sha256_before='9' * 64,
                   candidate_version=target['version'], candidate_source_revision=target['source_revision'])
    owner = dict(pid=2147483000, created=134405568600000000, hash='c' * 64)
    original = dict(schema_version='endpoint_windows_staged_update_v1', binding=binding,
                    binding_sha256=digest(binding), phase='switching', sequence=2, attempt_id=None,
                    owner=owner, safe_code=None,
                    switched_at='2026-11-30T23:59:00Z' if fault == 'old_switch' else '2026-12-01T00:01:00Z')
    terminal = dict(original, phase='rolled-back', sequence=4, safe_code='interrupted_source_restored')
    archive = f'signed-interrupted-source/{OPERATION}'
    receipt = dict(schema_version=1, operation_id=OPERATION, compound_id=COMPOUND, native_attempt_id=NATIVE_ATTEMPT,
                   source_version=source['version'], source_msi_sha256=source['package_sha256'],
                   native_outcome='unconfirmed', scope_sha256='1' * 64)
    write(f'{archive}/verified-before.json', receipt)
    terminal_receipt = dict(receipt, scope_sha256='2' * 64) if fault == 'receipt_changed' else receipt
    receipt_bytes = (json.dumps(terminal_receipt, indent=2) + '\n').encode()
    (tmp_path / archive / 'source-restored.json').write_bytes(receipt_bytes)
    write('staged-update.json', terminal)
    if fault != 'missing_mirror':
        write('staged-update-recovery.json', terminal)
    write(f'{archive}/staged-update.json', original)
    write(f'{archive}/staged-update-recovery.json', original)
    write(f'{archive}/upgrade.json', dict(schema_version=1, upgrade_id=COMPOUND, new_transaction_id=OPERATION,
          old_package_sha256=source['package_sha256'], new_package_sha256=target['package_sha256']))
    for name, operation, phase, transaction, package in [
        ('transaction.json', 'uninstall', 'msi-executing', OLD_TRANSACTION, source),
        ('child-transaction.json', 'install', 'msi-starting', OPERATION, target),
    ]:
        record = dict(schema_version=1, operation=operation, phase=phase, transaction_id=transaction,
                      startup_restored=False, package=dict(
                          version=package['version'], source_revision=package['source_revision'],
                          product_code=package['product_code'], sha256=package['package_sha256']))
        if fault == 'wrong_fence' and operation == 'install':
            record['phase'] = 'msi-executing'
        write(f'{archive}/{name}', record)
    if fault == 'live_fence':
        write(f'children/{OPERATION}/transaction.json', {})
    write(f'staged-recovery/{OPERATION}/reboot.json', dict(schema_version=2, binding_sha256=digest(binding),
          owner=owner, native_exit=None, attempt_id=ATTEMPT if fault == 'wrong_attempt' else NATIVE_ATTEMPT,
          boot='registry-boot-v1:example'))
    write(f'jobs/{ASSIGNMENT}/native-started.json', dict(assignment_id=DEVICE if fault == 'wrong_assignment' else ASSIGNMENT,
          attempt_id=ATTEMPT, sha256='0' * 64 if fault == 'wrong_setup' else 'e' * 64, utc='2026-12-01T00:00:00Z'))
    write('Agent/current.json', dict(version='3.2.195') if fault == 'selector_changed' else json.loads(selected))
    write('Agent/previous.json', dict(version='3.2.191') if fault == 'previous_selector_changed' else json.loads(previous))
    write('case.json', dict(assignment_id=ASSIGNMENT, device_id=DEVICE, attempt_id=ATTEMPT,
          phase='recovery_required', native_started=True, native_exit=21, native_created='2026-12-01T00:00:00Z',
          native_ended='2026-12-01T00:02:00Z', previous_native_id=None, companions=['original companion scope'],
          before=dict(foundation=source, core=dict(source, origin='msi')),
          release=dict(version=target['version'], source_revision=target['source_revision'],
                       sha256='e' * 64, msi_sha256=target['package_sha256'])))
    harness = tmp_path / 'observe.ps1'
    harness.write_text(r"""
param($Script,$Root,$Fault)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'parse failed'}
foreach($f in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){Invoke-Expression $f.Extent.Text}
$script:InstallerState=$Root;$script:StateRoot=$Root;$script:AgentRoot=Join-Path $Root 'Agent'
$script:ClientVersion='1.0.17'
$job=Read-BoundedJson (Join-Path $Root 'case.json') 65536
$script:DeviceId=$job.device_id
$script:Observations=0
function Assert-NoReparse($p){}
function Assert-AdministrativePath($p){}
function Assert-StagedOwnerDead($o){}
function Read-AdministrativeRecord($p,[switch]$PublicState){Read-BoundedJson $p 65536}
function Test-CoreOrNativeBusy{return $false}
function Test-RecoveredTargetBinding{return $false}
function Read-SetupPreflight($s){
 return @{
  foundation=@{version=$job.before.foundation.version;source_revision=$job.before.foundation.source_revision;package_sha256=$job.before.foundation.package_sha256;product_code=$job.before.foundation.product_code;native_verified=$true}
  core=@{version=$job.before.core.version;source_revision=$job.before.core.source_revision;package_sha256=$job.before.core.package_sha256;origin='msi';verified=$true}
  provenance=@{verified=$true;conflict=$false};pending=@{active_or_degraded=$false}
 }
}
function Restore-Companions {throw 'the interrupted-source verifier must not launch companions or MSI'}
function Observe-InstalledRuntime($job,$version,$context){
 if($version -cne '3.2.196' -or $context.companions[0] -cne 'original companion scope'){throw 'wrong observation scope'}
 $script:Observations++
 if($Fault -ceq 'changed_after_soak'){[IO.File]::WriteAllText((Join-Path $Root 'staged-update-recovery.json'),'{}')}
 return @{duration_seconds=181;samples=6;sensor_count=$(if($Fault -ceq 'no_sensor'){0}else{1});sensor_cpu_percent_max=0;services_stable=$true;companions_stable=$true;connected=$true}
}
function New-NativeProof($job,$after,$phase,$exit,$companions){
 return [ordered]@{foundation_version=$after.foundation.version;core_version=$after.core.version;source_revision=$after.foundation.source_revision;msi_sha256=$after.foundation.package_sha256;
 native_phase=$phase;exit_code=$exit;native_verified=$true;core_verified=$true;provenance_verified=$true;pending=$false;services_verified=$true;companions_restored=$companions;private=@{credential=$true;identity=$true;origin=$true;ca=$true}}
}
function Get-ClientHello{return @{ready=$true;client_version='1.0.17';foundation_version='3.2.196';core_version='3.2.196'}}
function Invoke-EndpointJson($method,$path,$body){
 if($method -cne 'POST' -or $path -cne '/agent/v1/setup-updates/hello' -or $script:Observations -ne 1){throw 'source hello missing'}
 return @{device_id=$script:DeviceId}
}
function Send-Progress($j,$phase,$proof,$code){
 $j.phase=$phase
 @{attempt_id=$j.attempt_id;phase=$phase;proof=$proof;safe_code=$code}|ConvertTo-Json -Depth 20 -Compress|Set-Content (Join-Path $Root 'wire.json')
}
Complete-NativeJob $job 'unused'
if($job.native_exit -ne 21){throw 'original wrapper exit was lost'}
""", encoding='utf-8')
    environment = {key: value for key, value in os.environ.items() if key.lower() != 'psmodulepath'}
    result = subprocess.run(['powershell.exe', '-NoProfile', '-File', str(harness), str(SCRIPT), str(tmp_path), fault],
                            capture_output=True, text=True, timeout=20, env=environment)
    assert result.returncode == 0, result.stdout + result.stderr
    report = SetupProgressV1.model_validate_json((tmp_path / 'wire.json').read_text(encoding='utf-8-sig'))
    if fault == 'none':
        assert report.phase == 'failed' and report.safe_code == 'native_interrupted_source_restored'
        assert report.proof.exit_code is None and report.proof.source_recovery.native_outcome == 'unconfirmed'
        assert str(report.proof.source_recovery.native_attempt_id) == NATIVE_ATTEMPT
        assert report.proof.source_recovery.restore_receipt_sha256 == hashlib.sha256(receipt_bytes).hexdigest()
    else:
        assert report.phase == 'recovery_required' and report.proof is None
