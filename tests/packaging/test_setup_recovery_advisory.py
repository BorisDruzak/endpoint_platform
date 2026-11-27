"""The Setup hello can show an interrupted local native attempt without a job."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest
from pc_agent.tests.windows.test_installer_fence import native_protected_root


SCRIPT = Path(__file__).resolve().parents[2] / 'packaging/windows/EndpointSetupUpdater.ps1'


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell Observer')
@pytest.mark.parametrize('fault', [
    'none', 'owner_live', 'recovery_owner_live', 'known_exit', 'missing_exit',
    'wrong_binding', 'wrong_attempt_owner', 'wrong_global_fence', 'missing_global_fence',
    'accepted', 'busy_child', 'never_entered_msi', 'untrusted_foundation_digest',
])
def test_hello_advises_only_on_bound_unconfirmed_local_native_switch(tmp_path, fault):
    operation = '11111111-1111-4111-8111-111111111111'
    previous = '22222222-2222-4222-8222-222222222222'
    compound = '33333333-3333-4333-8333-333333333333'
    attempt_id = '44444444-4444-4444-8444-444444444444'
    owner = dict(pid=42, created=134000000000000000, sid='S-1-5-18', elevated=True, hash='1' * 64)
    old = dict(version='3.2.205', source_revision='a' * 40, package_sha256='b' * 64,
               product_code='{11111111-1111-4111-8111-111111111111}')
    target = dict(version='3.2.277', source_revision='c' * 40, package_sha256='d' * 64,
                  product_code='{22222222-2222-4222-8222-222222222222}')

    def write(name, value):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True, separators=(',', ':')), encoding='ascii')

    binding = dict(operation_id=operation, old_release=old, new_release=target)
    binding_hash = hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    stage = dict(schema_version='endpoint_windows_staged_update_v1',
                 phase='accepted' if fault == 'accepted' else 'switching', attempt_id=None,
                 binding=binding, binding_sha256=binding_hash, owner=owner, switched_at='2026-11-05T17:50:43Z')
    native = dict(schema_version=2, binding_sha256='0' * 64 if fault == 'wrong_binding' else binding_hash,
                  owner={**owner, 'pid': 43} if fault == 'wrong_attempt_owner' else owner,
                  attempt_id=attempt_id, boot='registry-boot-v1:' + attempt_id,
                  native_exit=3010 if fault == 'known_exit' else None)
    if fault == 'missing_exit':
        native.pop('native_exit')
    write('staged-update.json', stage)
    write(f'staged-recovery/{operation}/reboot.json', native)
    if fault == 'recovery_owner_live':
        write(f'staged-recovery/{operation}/owner.json', dict(
            schema_version=1, operation_id=operation, binding_sha256=binding_hash,
            original_owner=owner, owner={**owner, 'pid': 43},
        ))
    write('upgrade.json', dict(schema_version=1, upgrade_id=compound, new_transaction_id=operation,
                              old_package_sha256=old['package_sha256'], new_package_sha256=target['package_sha256']))
    write(f'upgrades/{compound}/plan.json', dict(schema_version=1, phase='prepared', sequence=0,
          upgrade_id=compound, owner=owner, old=dict(transaction_id=previous, package=old),
          new=dict(transaction_id=operation, package=target), selected='a' * 64, previous=None))
    for intent, release, tx, name in [
        ('uninstall', old, previous, 'transaction.json'),
        ('install', target, operation, f'children/{operation}/transaction.json'),
    ]:
        if intent == 'uninstall' and fault == 'missing_global_fence':
            continue
        entered = (intent == 'uninstall' and fault != 'never_entered_msi') or fault == 'busy_child'
        write(name, dict(schema_version=1, operation=intent, transaction_id=tx,
                         phase='msi-executing' if entered else 'msi-starting',
                         startup_restored=False, selected='a' * 64, previous=None,
                         package=dict(sha256=('0' * 64 if fault == 'wrong_global_fence' and intent == 'uninstall'
                                              else release['package_sha256']),
                                      version=release['version'], product_code=release['product_code'],
                                      source_revision=release['source_revision'])))
    write('foundation.json', dict(schema_version=1, release=old))
    write('current.json', dict(version='3.2.205'))
    evidence = {path: path.read_bytes() for path in tmp_path.rglob('*.json')}

    harness = tmp_path / 'hello.ps1'
    harness.write_text(r"""
param($Script,$Root,$Fault)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors){throw ($errors -join '; ')}
foreach($name in @('Get-ClientHello','Get-RetainedNativeRecoveryAdvisory','ConvertTo-SetupCanonicalJson','Get-SetupCanonicalHash','Get-SetupTextHash')){
 $definition=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true)
 if(!$definition){throw "Missing function $name"}
 . ([scriptblock]::Create($definition.Extent.Text))
}
$script:InstallerState=$Root;$script:AgentRoot=$Root;$script:ClientVersion='1.0.14'
function Get-Service {param($Name,$ErrorAction) [pscustomobject]@{Status='Running'}}
function Test-CoreOrNativeBusy { return $true }
function Read-BoundedJson($path,$maximum){if(Test-Path -LiteralPath $path){Get-Content -LiteralPath $path -Raw|ConvertFrom-Json}}
function Read-AdministrativeRecord([string]$path,[switch]$PublicState){if($Fault -ceq 'untrusted_foundation_digest' -and $path -like '*foundation.json'){throw 'untrusted'};Read-BoundedJson $path}
function Assert-StagedOwnerDead($owner){if(($Fault -ceq 'owner_live' -and $owner.pid -eq 42) -or ($Fault -ceq 'recovery_owner_live' -and $owner.pid -eq 43)){throw 'owner_alive'}}
Get-ClientHello|ConvertTo-Json -Compress
""", encoding='ascii')
    result = subprocess.run(['powershell.exe', '-NoProfile', '-File', str(harness), str(SCRIPT), str(tmp_path), fault],
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr
    hello = json.loads(result.stdout)
    assert hello['ready'] is False
    assert hello['foundation_version'] == old['version']
    if fault == 'untrusted_foundation_digest':
        assert 'foundation_msi_sha256' not in hello
    else:
        assert hello['foundation_msi_sha256'] == old['package_sha256']
    assert hello['safe_code'] == ('local_native_outcome_unconfirmed' if fault in {'none', 'untrusted_foundation_digest'} else 'client_waiting_for_agent')
    assert {path: path.read_bytes() for path in tmp_path.rglob('*.json')} == evidence


@pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell and native installer ACL')
def test_hello_attests_msi_from_native_foundation_record(native_protected_root, tmp_path):
    from pc_agent.platform.windows.installer_fence import protect_state

    root = native_protected_root
    record = root / 'foundation.json'
    release = {'version': '3.2.205', 'package_sha256': 'a' * 64}
    record.write_text(json.dumps({'schema_version': 1, 'release': release}), encoding='utf-8')
    protect_state(record)
    (root / 'current.json').write_text(json.dumps({'version': release['version']}), encoding='utf-8')
    harness = tmp_path / 'native-hello.ps1'
    harness.write_text(r"""
param($Script,$Root)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors){throw ($errors -join '; ')}
foreach($f in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
 . ([scriptblock]::Create($f.Extent.Text))
}
function Get-Service {param($Name,$ErrorAction) [pscustomobject]@{Status='Running'}}
function Test-CoreOrNativeBusy {return $false}
$script:InstallerState=$Root;$script:AgentRoot=$Root;$script:ClientVersion='1.0.14'
Get-ClientHello | ConvertTo-Json -Compress
""", encoding='ascii')
    env = {key: value for key, value in os.environ.items() if key.lower() != 'psmodulepath'}
    output = subprocess.run(['powershell.exe', '-NoProfile', '-File', str(harness), str(SCRIPT), str(root)],
                            capture_output=True, text=True, timeout=20, env=env, check=True)
    hello = json.loads(output.stdout)
    assert hello['ready'] is True
    assert hello['foundation_version'] == release['version']
    assert hello['foundation_msi_sha256'] == release['package_sha256']
