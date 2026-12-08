"""Validate historical Support activation using externally supplied Windows FoD."""
from __future__ import annotations

from datetime import datetime, timedelta
import hashlib
import re

from endpoint_contracts.runtime_payload import read_json
from pc_agent.enrollment_identity import read_enrollment_device_id

from .support_access_native import assert_bootstrap_file, assert_private
from .support_access_os import CAPABILITIES, WindowsFOD, _BOOT_ID, run_fixed_powershell


AUDIT_NAME = 'os-servicing-external-activation.json'
_SHA256 = re.compile('[0-9a-f]{64}')
_RECEIPT_FIELDS = {
    'schema_version', 'state', 'operation_id', 'nonce', 'boot_id', 'capabilities',
    'firewall_reservation_name', 'firewall_reservation_description',
}
_AUDIT_FIELDS = {
    'schema_version', 'installed', 'device_id', 'dmi_uuid', 'receipt_sha256', 'payload_sha256',
    'component_version', 'historical_servicing', 'dependency_source', 'operation_id',
    'boot_id', 'recorded_at',
}

_LOG_TIME = r'(?P<time>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})'
_DISM_SERVER_ADD = re.compile(
    _LOG_TIME + r', Info +DISM +API: PID=[0-9]+ TID=[0-9]+ Input parameters: Session: [0-9]+, '
    r'Feature: OpenSSH\.Server~~~~0\.0\.1\.0, [^\r\n]* - DismAddCapabilityInternal')
_SESSION = r'(?P<session>[0-9]+_[0-9]+)'
_CBS_FORMAT = _LOG_TIME + r', Info +CBS +'
_CBS_PROOF = {
    'start': re.compile(_CBS_FORMAT + r'Session: ' + _SESSION +
                        r' initialized by client DISM Package Manager Provider'),
    'package': re.compile(_CBS_FORMAT + r'Exec: Processing started\.  Client: DISM Package Manager Provider, Session: '
                          + _SESSION + r', Package: OpenSSH-Server-Package~31bf3856ad364e35~amd64~~[0-9.]+, '
                          r'Identifier: OpenSSH-Server-Package'),
    'capability': re.compile(_CBS_FORMAT + r'Reporting capability session finalize status: (?P<status>[^,]+), '
                             r'client id: DISM Package Manager Provider, reboot count: (?P<reboots>[0-9]+), '
                             r'capabilities: OpenSSH\.Server~~1\.0, state: (?P<state>[^,]+), ID: ' + _SESSION
                             + r', RetryID: \(null\), retryStatus: 0, torn state reservicing: 0x0, download source: [0-9]+'),
    'end': re.compile(_CBS_FORMAT + r'Session: ' + _SESSION +
                      r' finalized\. Reboot required: (?P<reboot>[^,]+), RepairNeeded: (?P<repair>[^ ]+) '
                      r'\[HRESULT = (?P<result>[^\]]+)\]'),
}


def verify_legacy_cbs(cbs_lines, dism_lines, receipt_created: datetime) -> str:
    """Correlate the older receipt's creation with one completed CBS Server FoD session."""
    failure = 'support_legacy_cbs_unverified'
    receipt_created = receipt_created.replace(microsecond=0)
    starts = []
    for line in dism_lines:
        match = _DISM_SERVER_ADD.fullmatch(line.rstrip('\r\n'))
        if match:
            timestamp = datetime.fromisoformat(match['time'])
            if receipt_created <= timestamp <= receipt_created + timedelta(minutes=1):
                starts.append(timestamp)
                if len(starts) > 1:
                    raise ValueError(failure)
    if not starts:
        raise ValueError(failure)
    started, = starts
    evidence = {step: {} for step in _CBS_PROOF}
    for line in cbs_lines:
        if ', Info ' not in line or 'CBS ' not in line:
            continue
        for step, pattern in _CBS_PROOF.items():
            match = pattern.fullmatch(line.rstrip('\r\n'))
            if match:
                timestamp = datetime.fromisoformat(match['time'])
                if started - timedelta(seconds=5) <= timestamp <= started + timedelta(hours=2):
                    evidence[step].setdefault(match['session'], []).append((timestamp, match.groupdict()))
                break

    candidates = [session for session, entries in evidence['package'].items()
                  if any(abs(timestamp - started) <= timedelta(seconds=5) for timestamp, _ in entries)]
    if len(candidates) != 1:
        raise ValueError(failure)
    session, = candidates
    if any(len(step.get(session, ())) != 1 for step in evidence.values()):
        raise ValueError(failure)
    (begin, _), (package, _), (capability, installed), (end, result) = (
        entries[session][0] for entries in evidence.values())
    if (abs(begin - started) > timedelta(seconds=5) or not begin <= package < capability <= end
            or (installed['status'], installed['reboots'], installed['state']) != ('0x0', '0', 'Installed')
            or (result['reboot'], result['repair'], result['result']) != ('no', 'no', '0x00000000 - S_OK')):
        raise ValueError(failure)
    return session


def host_state(*, require_idle=True):
    return run_fixed_powershell(r'''
$computer = Get-CimInstance -ClassName Win32_ComputerSystemProduct
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
$pending = (Test-Path -LiteralPath (Join-Path $cbs 'RebootPending')) -or
    (Test-Path -LiteralPath (Join-Path $cbs 'PackagesPending')) -or
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$workers = @(if ($env:ENDPOINT_SUPPORT_REQUIRE_IDLE -eq '1') {
    Get-CimInstance -ClassName Win32_Process -Filter "Name='dism.exe' OR Name='DismHost.exe' OR Name='TiWorker.exe'"
})
$globalService = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'")
$safeService = $globalService.Count -eq 1 -and $globalService[0].State -eq 'Stopped' -and
    $globalService[0].StartMode -in @('Manual','Disabled') -and $globalService[0].ProcessId -eq 0
$openRules = @(foreach ($store in @('ActiveStore','PersistentStore')) {
    Get-NetFirewallRule -PolicyStore $store -Enabled True -Direction Inbound -Action Allow |
        Where-Object { $_.Name -eq 'OpenSSH-Server-In-TCP' }
})
$sshd = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='sshd.exe'" | ForEach-Object ProcessId)
$publicListeners = @(Get-NetTCPConnection -State Listen | Where-Object {
    ($_.LocalPort -eq 22 -or $_.OwningProcess -in $sshd) -and
        $_.LocalAddress -notin @('127.0.0.1','::1')
})
@{
    dmi_uuid = ([string]$computer.UUID).ToLowerInvariant()
    boot_id = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    settled = [bool](-not $pending -and $workers.Count -eq 0 -and $safeService -and
        $openRules.Count -eq 0 -and $publicListeners.Count -eq 0)
} | ConvertTo-Json -Compress
''', variables={'ENDPOINT_SUPPORT_REQUIRE_IDLE': '1' if require_idle else '0'})


def verify_held_source(root, expected_dmi, expected_digest):
    fod = WindowsFOD(root)
    assert_private(fod.path)
    with fod.path.open('rb') as stream:
        raw = stream.read(8193)
    receipt = read_json(raw, 8192)
    if (hashlib.sha256(raw).hexdigest() != expected_digest or set(receipt) != _RECEIPT_FIELDS
            or type(receipt['schema_version']) is not int or receipt['schema_version'] != 2
            or receipt['state'] != 'servicing' or receipt['capabilities'] != [CAPABILITIES[1]]
            or receipt['firewall_reservation_name'] != 'OpenSSH-Server-In-TCP'):
        raise ValueError('support_external_receipt_mismatch')
    operation = fod.operation_root(receipt)
    if receipt['firewall_reservation_description'] != 'Endpoint Support OpenSSH preparation ' + receipt['operation_id']:
        raise ValueError('support_external_receipt_mismatch')
    assert_private(operation)
    if not operation.is_dir() or next(operation.iterdir(), None) is not None:
        raise ValueError('support_external_operation_not_empty')
    current = host_state()
    if current['dmi_uuid'] != expected_dmi:
        raise ValueError('support_identity_conflict')
    before, after = receipt['boot_id'], current['boot_id']
    if (current['settled'] is not True or not isinstance(after, str)
            or not _BOOT_ID.fullmatch(before) or not _BOOT_ID.fullmatch(after)
            or datetime.fromisoformat(after) <= datetime.fromisoformat(before)):
        raise ValueError('support_external_host_not_settled')
    return fod, receipt, current


def verify_external_dependencies(root, expected_dmi, expected_digest):
    fod, receipt, current = verify_held_source(root, expected_dmi, expected_digest)
    if fod.capabilities() != dict.fromkeys(CAPABILITIES, 'Installed'):
        raise ValueError('support_external_capabilities_unavailable')
    dependencies = fod.verify()
    # The capability query may start a read-only servicing worker of its own.
    if host_state(require_idle=False) != current:
        raise ValueError('support_external_host_not_settled')
    return dependencies, {'operation_id': receipt['operation_id'], 'boot_id': current['boot_id']}


def enrolled_device_id(root):
    identity = root.parent / 'Agent' / 'enrollment-identity.json'
    assert_bootstrap_file(identity)
    return str(read_enrollment_device_id(identity))


def _read_prior_activation(root):
    audit_path = root / AUDIT_NAME
    assert_private(audit_path)
    with audit_path.open('rb') as stream:
        audit = read_json(stream.read(8193), 8192)
    if (set(audit) != _AUDIT_FIELDS or type(audit['schema_version']) is not int
            or audit['schema_version'] != 1 or audit['installed'] is not True
            or audit['historical_servicing'] != 'unresolved'
            or audit['dependency_source'] != 'externally_provisioned_inbox'
            or not isinstance(audit['receipt_sha256'], str) or not _SHA256.fullmatch(audit['receipt_sha256'])
            or not isinstance(audit['payload_sha256'], str) or not _SHA256.fullmatch(audit['payload_sha256'])
            or not isinstance(audit['boot_id'], str) or not _BOOT_ID.fullmatch(audit['boot_id'])):
        raise ValueError('support_external_audit_invalid')
    if enrolled_device_id(root) != audit['device_id']:
        raise ValueError('support_identity_conflict')
    return audit


def verify_prior_cleanup(root, device_id, receipt, receipt_digest):
    """Check prior authorization for app removal without querying Windows servicing."""
    audit = _read_prior_activation(root)
    if (audit['device_id'] != device_id or audit['receipt_sha256'] != receipt_digest
            or audit['operation_id'] != receipt['operation_id']
            or not _BOOT_ID.fullmatch(receipt['boot_id'])
            or datetime.fromisoformat(audit['boot_id']) <= datetime.fromisoformat(receipt['boot_id'])):
        raise ValueError('support_external_audit_invalid')
    current = run_fixed_powershell(r'''
$computer = Get-CimInstance -ClassName Win32_ComputerSystemProduct
@{ dmi_uuid = ([string]$computer.UUID).ToLowerInvariant() } | ConvertTo-Json -Compress
''')
    if current['dmi_uuid'] != audit['dmi_uuid']:
        raise ValueError('support_identity_conflict')


def verify_prior_activation(root):
    audit = _read_prior_activation(root)
    dependencies, original = verify_external_dependencies(root, audit['dmi_uuid'], audit['receipt_sha256'])
    if original['operation_id'] != audit['operation_id'] or original['boot_id'] < audit['boot_id']:
        raise ValueError('support_external_audit_invalid')
    return dependencies
