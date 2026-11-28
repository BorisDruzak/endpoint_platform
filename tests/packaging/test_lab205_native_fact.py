import json
import os
from pathlib import Path
import subprocess
from uuid import UUID, uuid5

import pytest


FRAGMENT = Path(__file__).resolve().parents[2] / 'tools/recovery/Lab205NativeFact.ps1'
DEVICE = 'd002b2e1-50fa-427f-bcfd-f687cfe7b3f8'
OPERATION = '626f49da-7be0-42fc-b983-8777fe7fe08f'
OTHER_OPERATION = '21111111-1111-4111-8111-111111111111'
ANCHOR = '31111111-1111-4111-8111-111111111111'
TARGET = {
    'version': '3.2.205',
    'product_code': '{BB088838-672A-4C0C-860F-F0A683F3215C}',
    'source_revision': 'f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649',
    'package_sha256': '689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f',
}
SOURCE = {
    'version': '3.2.192',
    'product_code': '{ED424664-ADA7-496F-8E49-D43E053091AB}',
    'source_revision': '050b541ff0783678ef34df804455ba7f602660a6',
    'package_sha256': '32d3888e7ee1ddbe15dc262200ac4365ea3279cbd52bab02077d0dde5e6ae1ff',
}


def fact(operation, *, previous=None, acknowledged=False, release=TARGET):
    native = {**release, 'exit_code': 0}
    native['msi_sha256'] = native.pop('package_sha256')
    cleanup = {'support': 'not_applicable', 'browser': 'not_applicable'}
    binding = {
        'device_id': DEVICE,
        'event_id': str(uuid5(UUID('847e53a8-25cd-47b4-832c-34b203231aed'), operation + ':installed')),
        'generation_id': str(uuid5(UUID(ANCHOR), DEVICE)),
        'sequence': 1 if previous is None else previous['sequence'] + 1,
    }
    event = {
        **binding, 'schema_version': 'endpoint_installation_event_v1', 'action': 'installed',
        'previous_event_id': None if previous is None else previous['event_id'],
        'occurred_at': '2026-11-28T03:45:18.470000Z', 'native': native.copy(), 'cleanup': cleanup.copy(),
    }
    ack = None
    if acknowledged:
        ack = {
            **binding, 'schema_version': 'endpoint_installation_event_ack_v1',
            'state': 'installed', 'received_at': '2026-11-28T03:50:00Z',
        }
    return {
        'transaction_id': operation, 'action': 'installed', 'occurred_at': '2026-11-28T03:45:18.470000+00:00',
        'native': native, 'cleanup': cleanup, 'device_id': DEVICE, 'event': event, 'ack': ack,
        'delivery': 'delivered' if acknowledged else 'pending',
    }


@pytest.mark.skipif(os.name != 'nt', reason='runs Windows PowerShell 5.1')
@pytest.mark.parametrize(('change', 'expected'), [
    ('valid', 'pending'), ('acknowledged', 'acknowledged'), ('missing', 'LAB205_FACT_UNAVAILABLE'),
    ('other_pending', 'LAB205_FACT_CONFLICT'), ('invalid_ack', 'LAB205_FACT_CONFLICT'),
    ('event_id', 'LAB205_FACT_CONFLICT'), ('event_proof', 'LAB205_FACT_CONFLICT'),
    ('wrong_generation', 'LAB205_FACT_CONFLICT'), ('wrong_target', 'LAB205_FACT_SCOPE_INVALID'),
    ('bad_anchor', 'LAB205_FACT_CONFLICT'), ('unprotected', 'LAB205_FACT_UNPROTECTED'),
    ('wrong_device', 'LAB205_FACT_CONFLICT'), ('later_install', 'LAB205_FACT_CONFLICT'),
    ('missing_admin_ace', 'LAB205_FACT_UNPROTECTED'), ('unsafe_namespace', 'LAB205_FACT_UNPROTECTED'),
    ('target_first', 'LAB205_FACT_CONFLICT'), ('prior_target', 'LAB205_FACT_CONFLICT'),
    ('wrong_source_msi', 'LAB205_FACT_CONFLICT'),
])
def test_canonical_journal_projection_is_read_only(tmp_path, change, expected):
    state = tmp_path / 'installer-state'
    journal_dir = state / 'installation-events'
    journal_dir.mkdir(parents=True)
    anchor = {'schema_version': 1, 'anchor_id': ANCHOR}
    source = TARGET if change == 'prior_target' else SOURCE.copy()
    if change == 'wrong_source_msi':
        source['package_sha256'] = 'f' * 64
    earlier = fact(OTHER_OPERATION, acknowledged=change != 'other_pending', release=source)
    wanted = fact(OPERATION, previous=earlier['event'], acknowledged=change in ('acknowledged', 'invalid_ack', 'later_install'))
    facts = [earlier, wanted]
    target = TARGET.copy()
    if change == 'target_first':
        facts = [fact(OPERATION)]
    elif change == 'missing':
        facts.pop()
    elif change == 'invalid_ack':
        wanted['ack']['sequence'] += 1
    elif change == 'event_id':
        wanted['event']['event_id'] = OTHER_OPERATION
    elif change == 'event_proof':
        wanted['event']['native']['msi_sha256'] = 'f' * 64
    elif change == 'wrong_generation':
        wanted['event']['generation_id'] = OTHER_OPERATION
    elif change == 'wrong_target':
        target['package_sha256'] = 'f' * 64
    elif change == 'wrong_device':
        wanted['device_id'] = OTHER_OPERATION
    elif change == 'later_install':
        facts.append(fact('41111111-1111-4111-8111-111111111111', previous=wanted['event']))
    journal = {'schema_version': 1, 'facts': facts}
    anchor_mirror = anchor.copy()
    if change == 'bad_anchor':
        anchor_mirror['anchor_id'] = OTHER_OPERATION
    inputs = {
        state / 'installation-events-anchor.json': anchor_mirror,
        journal_dir / 'anchor.json': anchor,
        journal_dir / 'journal.json': journal,
        tmp_path / 'target.json': target,
    }
    for path, obj in inputs.items():
        path.write_text(json.dumps(obj), encoding='ascii')
    original_bytes = {path: path.read_bytes() for path in inputs}
    script = tmp_path / 'invoke.ps1'
    script.write_text(r'''param($Fragment,$State,$Target,$Operation,$Device,$Case)
$ErrorActionPreference='Stop'
function Assert-NoReparse([string]$Path){}
function Assert-AdministrativePath([string]$Path){}
function Get-Acl([string]$LiteralPath){
  $rules = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'
  if ($Case -ceq 'unprotected') { $rules = 'O:BAG:BAD:(A;;FA;;;SY)(A;;FA;;;BA)' }
  if ($Case -ceq 'missing_admin_ace') { $rules = 'O:BAG:BAD:P(A;;FA;;;SY)' }
  if ($Case -ceq 'unsafe_namespace' -and $LiteralPath -ceq $State) { $rules += '(A;;0x40;;;BU)' }
  $acl = [Security.AccessControl.FileSecurity]::new()
  $acl.SetSecurityDescriptorSddlForm($rules)
  return $acl
}
function Read-AdministrativeRecord([string]$Path){Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json}
. $Fragment
try {
  $binding = Get-Content -Raw -LiteralPath $Target | ConvertFrom-Json
  $reply=Get-Lab205ExistingInstallationFact -InstallerState $State -OperationId $Operation -DeviceId $Device -Target $binding
  if ($Case -ceq 'acknowledged') {
      $repeat=Get-Lab205ExistingInstallationFact -InstallerState $State -OperationId $Operation -DeviceId $Device -Target $binding
      if (($repeat | ConvertTo-Json -Compress) -cne ($reply | ConvertTo-Json -Compress)) { throw 'repeat result differs' }
  }
  $reply | ConvertTo-Json -Compress
}
catch { Write-Output $_.Exception.Message }
''', encoding='ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(script), str(FRAGMENT),
         str(state), str(tmp_path / 'target.json'), OPERATION, DEVICE, change],
        capture_output=True, text=True, timeout=12,
    )
    assert result.returncode == 0, result.stderr
    if expected.startswith('LAB205'):
        assert result.stdout.strip() == expected
    else:
        assert json.loads(result.stdout) == {
            'status': expected, **{key: wanted['event'][key] for key in ('event_id', 'generation_id', 'sequence')},
        }
    assert {path: path.read_bytes() for path in inputs} == original_bytes
