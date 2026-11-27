"""Scoped observer settlement accepts only the reviewed adopted-owner evidence."""

import hashlib
import os
from pathlib import Path
import subprocess

import pytest

from tests.packaging.test_setup_target_recovery import OPERATION, canonical


SCRIPT = Path(__file__).resolve().parents[2] / 'tools/support/Resolve-AdoptedSetupHold.ps1'
ATTEMPT = '44444444-4444-4444-8444-444444444444'
ASSIGNMENT = '33333333-3333-4333-8333-333333333333'


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell observer')
@pytest.mark.parametrize('fault', [
    'none', 'stage_pin', 'grant_pin', 'finish', 'completion', 'attempt', 'marker',
    'wrong_source', 'foreign_owner', 'wrong_attempt_path', 'active', 'target',
])
def test_adopted_setup_hold_binds_reviewed_protected_receipts(tmp_path, fault):
    target = dict(version='3.2.205', source_revision='a' * 40, package_sha256='b' * 64)
    source = dict(version='3.2.192', source_revision='c' * 40, package_sha256='d' * 64)
    owner = dict(pid=1234, created=134383746580000000, sid='S-1-5-18', elevated=True, hash='9' * 64)
    recovered_owner = {**owner, 'pid': 1235, 'created': owner['created'] + 900 * 10**7}
    if fault == 'foreign_owner':
        recovered_owner['hash'] = '0' * 64
    binding = dict(operation_id=OPERATION, old_release=source, new_release=target,
                   candidate_version=target['version'], candidate_source_revision=target['source_revision'],
                   candidate_tree_sha256='7' * 64)
    stage = dict(schema_version='endpoint_windows_staged_update_v1', phase='accepted',
                 binding=binding, binding_sha256=digest(binding), owner=owner)
    archive_attempt = ATTEMPT
    completion = dict(transaction_id=OPERATION, operation='install', phase='complete', startup_restored=True,
                      package=dict(version=target['version'], source_revision=target['source_revision'],
                                   sha256=target['package_sha256']))
    selector = b'{"current":"exact"}'
    output = tmp_path / 'Agent'
    output.mkdir()
    (output / 'current.json').write_bytes(selector)
    relative = f'transactions/{OPERATION}/attempts/{archive_attempt}/completed.json'
    fence_attempt = OPERATION if fault == 'wrong_attempt_path' else archive_attempt
    grant = dict(schema_version=1, transaction_id=OPERATION, package=target, owner=recovered_owner,
                 completion=completion, completion_relative=relative, compound_plan_sha256='4' * 64,
                 native_fence_relative=f'children/{OPERATION}/{fence_attempt}/transaction.json',
                 selection=dict(selected_sha256=hashlib.sha256(selector).hexdigest(),
                                previous_sha256=None, tree_sha256='7' * 64))
    scope = dict(assignment=ASSIGNMENT, attempt=ATTEMPT, operation=OPERATION,
                 stage_sha256=digest(stage), grant_sha256=digest(grant), target_sha256='e' * 64)
    finish = dict(schema_version=1, grant_sha256=digest(grant))
    marker = dict(assignment_id=ASSIGNMENT, attempt_id=ATTEMPT, sha256=scope['target_sha256'],
                  utc='2026-11-05T17:50:43Z')
    if fault == 'stage_pin':
        stage['sequence'] = 12
    if fault == 'grant_pin':
        grant['owner'] = owner
    if fault == 'finish':
        finish['grant_sha256'] = '0' * 64
    if fault == 'marker':
        marker['attempt_id'] = OPERATION
    if fault == 'completion':
        completion = {**completion, 'phase': 'msi-complete'}
    rows = {
        'scope.json': scope, 'marker.json': marker, 'staged-update.json': stage,
        relative: completion,
        f'transactions/{OPERATION}/native-continuation-grant.json': grant,
        f'transactions/{OPERATION}/native-continuation-finished.json': finish,
    }
    for name, value in rows.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(canonical(value))
    (tmp_path / 'fixture_hash.py').write_text(
        'import hashlib, json, sys\n'
        'data = json.dumps(json.load(sys.stdin), sort_keys=True, separators=(",", ":"))\n'
        'print(hashlib.sha256(data.encode()).hexdigest())\n',
        encoding='utf-8',
    )
    harness = tmp_path / 'verify.ps1'
    harness.write_text(r'''
param($Script,$Root,$Fault)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'parse failed'}
$function=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-AdoptedTargetEvidence'},$false)
if(!$function){throw 'adopted owner verifier missing'}
Invoke-Expression $function.Extent.Text
$script:InstallerState=$Root;$script:AgentRoot=Join-Path $Root 'Agent'
function Assert-AdministrativePath($path) { if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw 'missing evidence'} }
function Read-BoundedJson($path,$limit) {Get-Content -LiteralPath $path -Raw|ConvertFrom-Json}
function Read-AdministrativeRecord([string]$path,[switch]$PublicState) {
 if(!$PublicState){throw 'public native receipt used the wrong ACL contract'}
 Assert-AdministrativePath $path
 return Read-BoundedJson $path 65536
}
function Get-SetupCanonicalHash($value) {
 $inline=$value|ConvertTo-Json -Depth 20 -Compress
 $result=$inline|python (Join-Path $Root 'fixture_hash.py')
 if($LASTEXITCODE -ne 0){throw 'hash fixture failed'}
 return $result
}
function Test-CoreOrNativeBusy {return $Fault -ceq 'active'}
function Assert-FullSetupSource($after,$release){if($Fault -ceq 'target'){throw 'target mismatch'};return 'ALREADY_CURRENT'}
$scope=Read-BoundedJson "$Root/scope.json"
$job=[pscustomobject]@{assignment_id=$scope.assignment;attempt_id=$scope.attempt;phase='recovery_required';
 native_exit=21;native_started=$true;native_stage='switching';previous_native_id=$null;
 native_created='2026-11-05T17:50:44Z';native_ended='2026-11-05T17:56:28Z';
 before=@{foundation=@{version='3.2.192';source_revision=('c'*40);package_sha256=('d'*64)}};
 release=@{version='3.2.205';source_revision=('a'*40);msi_sha256=('b'*64);sha256=('e'*64)}}
if($Fault -ceq 'attempt'){$job.attempt_id=$scope.operation}
if($Fault -ceq 'wrong_source'){$job.before.foundation.package_sha256='0'*64}
$result=Test-AdoptedTargetEvidence $job @{core=@{origin='msi'}} $scope "$Root/marker.json"
if($result -cne ($Fault -ceq 'none')){throw ('unexpected evidence result: '+$result)}
''', encoding='utf-8')
    environment = {key: value for key, value in os.environ.items() if key.lower() != 'psmodulepath'}
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-File', str(harness), str(SCRIPT), str(tmp_path), fault],
        capture_output=True, text=True, timeout=35, env=environment,
    )
    assert result.returncode == 0, result.stdout + result.stderr
