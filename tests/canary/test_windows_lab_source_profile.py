import shutil
import subprocess
import os
import hashlib
import json
from pathlib import Path
from uuid import UUID, uuid4, uuid5

import pytest


SCRIPT = Path(__file__).parents[2] / "tools/canary/Collect-WindowsLabSourceProfile.ps1"
POWERSHELL = shutil.which("powershell")


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
def test_source_collector_rejects_arguments_without_observing_system():
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(SCRIPT), "-SourceVersion", "3.2.205"],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode != 0
    assert not result.stdout.strip()
    assert "lab_source_arguments_forbidden" in result.stderr


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
def test_source_collector_rejects_non_product_machine():
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(SCRIPT)],
        capture_output=True, text=True, timeout=20,
    )
    if result.returncode == 0:
        pytest.skip("Running on an authentic installed source")
    assert not result.stdout.strip()
    assert "lab_source_" in result.stderr


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
@pytest.mark.parametrize(
    ("leaf_sddl", "parent_sddl", "expected"),
    [
        ("O:SYD:(A;;FA;;;SY)(A;;FR;;;BU)", "O:BAD:(A;;0x2;;;BU)(A;OICIIO;GA;;;CO)", ""),
        ("O:SYD:(A;;FA;;;SY)(A;;0x2;;;BU)", "O:BAD:(A;;FA;;;BA)", "lab_source_untrusted_acl"),
        ("O:BUD:(A;;FA;;;SY)", "O:BAD:(A;;FA;;;BA)", "lab_source_untrusted_acl"),
        ("O:SYD:(A;;FA;;;SY)", "O:BAD:(A;;0x40;;;BU)", "lab_source_untrusted_acl"),
        ("O:SYD:(A;;FA;;;SY)", "O:BAD:(A;;0x40000;;;BU)", "lab_source_untrusted_acl"),
        ("O:SYD:(D;;FR;;;BU)(A;;FA;;;SY)", "O:BAD:(A;;FA;;;BA)", "lab_source_untrusted_acl"),
        ("O:SYD:NO_ACCESS_CONTROL", "O:BAD:(A;;FA;;;BA)", "lab_source_untrusted_acl"),
    ],
)
def test_source_file_checks_leaf_and_ancestor_acls(tmp_path, leaf_sddl, parent_sddl, expected):
    sample = tmp_path / "evidence.json"
    sample.touch()
    command = r"""
$ErrorActionPreference = 'Stop'
$token = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:TEST_LAB_COLLECTOR,[ref]$token,[ref]$errors)
if ($errors) { throw 'Collector parse failed' }
foreach ($definition in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
function Get-Acl {
    param($LiteralPath)
    $sddl = if ($LiteralPath -eq $env:TEST_LEAF) {
        $env:TEST_LEAF_SDDL
    } elseif ($LiteralPath -eq [IO.Path]::GetDirectoryName($env:TEST_LEAF)) {
        $env:TEST_PARENT_SDDL
    } else {
        'O:BAD:(A;;FA;;;BA)'
    }
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    $buffer = [byte[]]::new($descriptor.BinaryLength)
    $descriptor.GetBinaryForm($buffer, 0)
    $acl = [pscustomobject]@{ Binary = $buffer }
    $acl | Add-Member ScriptMethod GetSecurityDescriptorBinaryForm { return ,$this.Binary }
    return $acl
}
try { Assert-LocalFile $env:TEST_LEAF }
catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"""
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, timeout=15, check=False,
        env={
            **os.environ,
            "TEST_LAB_COLLECTOR": str(SCRIPT),
            "TEST_LEAF": str(sample),
            "TEST_LEAF_SDDL": leaf_sddl,
            "TEST_PARENT_SDDL": parent_sddl,
        },
    )
    assert result.returncode == bool(expected), result.stderr
    assert result.stderr.strip() == expected
    assert not result.stdout.strip()


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ("$fact.delivery = 'pending'", "lab_source_native_ack"),
        ("$ack.sequence = 1", "lab_source_native_ack"),
        ("$ack.generation_id = [guid]::NewGuid().ToString()", "lab_source_native_ack_binding"),
        ("$event.native.msi_sha256 = 'wrong'", "lab_source_native_ack"),
        ("$event.native.exit_code = 21", "lab_source_native_ack"),
    ],
)
def test_native_ack_projection_fails_closed(change, expected):
    command = r"""
$token = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:TEST_LAB_COLLECTOR, [ref]$token, [ref]$errors)
if ($errors) { throw 'Collector parse failed' }
$definition = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Read-NativeAck'}, $false)
. ([scriptblock]::Create($definition.Extent.Text))
$state = [IO.Path]::GetTempPath()
$event = @{device_id=[guid]::NewGuid().ToString(); event_id=[guid]::NewGuid().ToString(); generation_id=[guid]::NewGuid().ToString(); action='installed'; sequence=2; native=@{exit_code=0;version='3.2.205';product_code='{test}';msi_sha256='frozen';source_revision='revision'}}
$ack = @{state='installed';device_id=$event.device_id;event_id=$event.event_id;generation_id=$event.generation_id;sequence=2;received_at='2026-11-29T00:00:00Z'}
$fact = @{delivery='delivered';event=$event;ack=$ack}
function Read-Fact { @{facts=@($fact)} }
$release = @{version='3.2.205';product='{test}';msi='frozen';revision='revision'}
Read-NativeAck $release | Out-Null
""" + change + r"""
try { Read-NativeAck $release | Out-Null; exit 2 }
catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"""
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, timeout=15, check=False,
        env={**os.environ, "TEST_LAB_COLLECTOR": str(SCRIPT)},
    )
    assert result.returncode == 1, result.stderr
    assert result.stderr.strip() == expected
    assert not result.stdout.strip()


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
@pytest.mark.parametrize("fault", [None, "active", "missing_complete", "changed_ready", "unrelated_request",
    "unrelated_stage", "changed_binding", "different_copy", "native_hold", "wrong_successor",
    "candidate_tree", "msi_tree", "live_owner", "child_transaction", "standalone", "standalone_missing",
    "standalone_unrelated", "standalone_changed", "standalone_bad_tree", "standalone_active", "standalone_wrong_ack", "standalone_unlinked_ack", "standalone_unrelated_stage",
    "standalone_missing_outer", "standalone_outer_native", "standalone_outer_action", "standalone_removed_tx",
    "standalone_reused_tx", "standalone_ack_schema", "standalone_current_ack"])
def test_stock_277_retained_native_records_require_exact_completed_chain(tmp_path, fault):
    state = tmp_path / "installer-state"
    state.mkdir()

    def write(path, data):
        raw = json.dumps(data, separators=(",", ":")).encode("ascii")
        path.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    barrier = dict(schema_version=1, upgrade_id=str(uuid4()), new_transaction_id=str(uuid4()),
        old_package_sha256="1"*64, new_package_sha256="2"*64)
    product = "{16571AA2-8CEE-4DEA-B5F6-E137E862B17E}"
    revision = "3"*40
    inventory_path = state / "versions" / "3.2.277"
    inventory_path.mkdir(parents=True)
    files = [
        dict(path="pc_agent.exe", size=10, sha256="a"*64),
        dict(path="runtime-contract.json", size=20, sha256="b"*64),
        dict(path="_internal/example.dll", size=30, sha256="c"*64),
    ]
    write(inventory_path / "endpoint-update-manifest.json",
        dict(schema_version=1, version="3.2.277", source_revision=revision, files=files))

    def tree_hash(renamed):
        lines = [f"{item['path'] if not renamed or item['path'] != 'pc_agent.exe' else 'endpoint_agent_core.exe'}"
                 f"\0{item['size']}\0{item['sha256']}\n" for item in files]
        return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest()

    assert tree_hash(False) != tree_hash(True)
    history = state / "upgrade-history" / barrier["upgrade_id"]
    history.mkdir(parents=True)
    write(state / "upgrade.json", barrier)
    write(history / "barrier.json", barrier)
    ready = dict(barrier, successor_product_code=product, source_revision=revision, phase="ready")
    ready_hash = write(history / "ready.json", ready)
    complete = dict(barrier, successor_product_code=product, source_revision=revision, ready_sha256=ready_hash)
    if fault != "missing_complete":
        write(history / "complete.json", complete)
    if fault == "changed_ready":
        (history / "ready.json").write_bytes((history / "ready.json").read_bytes() + b" ")

    new = dict(schema_version="endpoint_windows_release_v1", version="3.2.277",
        source_revision=revision, package_sha256=barrier["new_package_sha256"], product_code=product,
        initial_runtime_tree_sha256="4"*64 if fault == "msi_tree" else tree_hash(True))
    old = dict(new, version="3.2.205", package_sha256=barrier["old_package_sha256"], source_revision="9"*40)
    binding = dict(operation_id=str(uuid4()), old_release=old, new_release=new,
        candidate_version="3.2.277", candidate_source_revision=revision,
        candidate_tree_sha256="4"*64 if fault == "candidate_tree" else tree_hash(False),
        selected_before='{"version":"3.2.205"}'.encode().hex(), previous_before=None,
        selected_tree_sha256_before="5"*64, previous_tree_sha256_before=None)
    if fault == "unrelated_stage":
        old["package_sha256"] = "8"*64
    digest = hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if fault == "changed_binding":
        binding["selected_tree_sha256_before"] = "6"*64
    stage = dict(schema_version="endpoint_windows_staged_update_v1", binding=binding, binding_sha256=digest,
        phase="trial" if fault == "active" else "accepted", sequence=5, attempt_id=str(uuid4()),
        owner=dict(pid=1234, created=134000000000000000, hash="7"*64, sid="S-1-5-18", elevated=True),
        switched_at="2026-11-29T03:32:55.123456+00:00", safe_code=None)
    write(state / "staged-update.json", stage)
    write(state / "staged-update-recovery.json", dict(stage, sequence=6) if fault == "different_copy" else stage)
    write(state / "staged-trial-request.json", dict(operation_id=binding["operation_id"],
        attempt_id=str(uuid4()) if fault == "unrelated_request" else stage["attempt_id"],
        binding_sha256=digest, created_ns=987654321))
    if fault == "native_hold":
        write(state / "native-continuation.json", {})
    if fault == "child_transaction":
        child = state / "children" / str(uuid4())
        child.mkdir(parents=True)
        write(child / "transaction.json", {})

    historical = fault == "standalone" or (fault or "").startswith("standalone_")
    if historical:
        msi290 = "cc572d641f64b67b2aa320aa5eafca2bd2554c8b48a669809cf445ee72002400"
        rev290 = "c212bcb703b4656848299fd62cecf7d4deb16269"
        product290 = "{4649A858-0D2E-4542-BA07-CA88E3D44FF6}"
        msi287 = "f4c3184c53a3f09637e2b9cc056b95787e1029e01f5343783879c8c204a76a24"
        barrier.update(old_package_sha256=msi287, new_package_sha256=msi290)
        write(state / "upgrade.json", barrier)
        write(history / "barrier.json", barrier)
        ready_hash = write(history / "ready.json", dict(barrier, successor_product_code=product290,
            source_revision=rev290, phase="ready"))
        write(history / "complete.json", dict(barrier, successor_product_code=product290,
            source_revision=rev290, ready_sha256=ready_hash))
        new.update(version="3.2.290", source_revision=rev290, package_sha256=msi290, product_code=product290,
            initial_runtime_tree_sha256="98dd3389b9e89451f2a92a814fcb188ae3685a4596d8f6ee633e7c89f9a9d5c8")
        old.update(version="3.2.287", source_revision="2dfb0be749b4e3fdc18b7749e1d1b3895963bc12",
            package_sha256=msi287, product_code="{F5C295CF-2C9D-4CD5-8C52-73DD84946FC2}")
        binding.update(operation_id=str(uuid4()) if fault == "standalone_unrelated_stage" else barrier["new_transaction_id"],
            candidate_version="3.2.290", candidate_source_revision=rev290,
            candidate_tree_sha256="60780e11de8e5900700013f0f6d445a7d6bb9019ce0daea26621cd8cbe9a4cef")
        if fault == "standalone_bad_tree":
            binding["candidate_tree_sha256"] = "8"*64
        digest = hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        stage.update(binding_sha256=digest)
        write(state / "staged-update.json", stage)
        write(state / "staged-update-recovery.json", stage)
        write(state / "staged-trial-request.json", dict(operation_id=binding["operation_id"],
            attempt_id=stage["attempt_id"], binding_sha256=digest, created_ns=987654321))
        package = dict(new, version="3.2.277", source_revision=revision, product_code=product,
            package_sha256="2"*64, initial_runtime_tree_sha256=tree_hash(True))
        transaction = str(uuid4())
        completed = state / "transactions" / transaction / "completed.json"
        completed.parent.mkdir(parents=True)
        receipt_hash = write(completed, dict(schema_version=1, transaction_id=transaction, operation="install",
            phase="complete", startup_restored=True, selected=None, previous=None, service_states={},
            service_startup={}, sequence=5, helpers={}, package=dict(sha256="2"*64, version="3.2.277",
                package_code="{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}",
                source_revision=revision, product_code=product)))
        if fault != "standalone_missing":
            write(state / "standalone-lifecycle.json", dict(schema_version=1, transaction_id=transaction,
                operation="install", package=package, previous_upgrade_id=barrier["upgrade_id"],
                previous_ready_sha256="f"*64 if fault == "standalone_unrelated" else ready_hash,
                receipt_sha256=receipt_hash))
        if fault == "standalone_changed":
            completed.write_bytes(completed.read_bytes() + b" ")
        if fault == "standalone_active":
            write(state / "transaction.json", {})
        journal = state / "installation-events" / "journal.json"
        journal.parent.mkdir()
        device, generation = (str(uuid4()) for _ in range(2))
        namespace = UUID("847e53a8-25cd-47b4-832c-34b203231aed")
        previous = str(uuid4())
        facts = []
        for action, sequence, tx in (
            ("installed", 4, barrier["new_transaction_id"]), ("removed", 5, str(uuid4())),
            ("installed", 6, transaction),
        ):
            event_id = str(uuid5(namespace, f"{tx}:{action}"))
            identity = dict(device_id=device, generation_id=generation, event_id=event_id, sequence=sequence)
            native = dict(exit_code=0, version="3.2.290", msi_sha256=msi290,
                          product_code=product290, source_revision=rev290)
            if sequence == 6:
                native.update(version="3.2.277", msi_sha256="2"*64, product_code=product, source_revision=revision)
            cleanup = {field: "complete" if action == "removed" else "not_applicable"
                       for field in ("support", "browser")}
            facts.append(dict(transaction_id=tx, delivery="delivered", action=action, device_id=device,
                native=native.copy(), cleanup=cleanup.copy(), occurred_at="2026-11-30T00:00:00.123456+00:00",
                event=dict(identity, schema_version="endpoint_installation_event_v1", action=action,
                    previous_event_id=previous, cleanup=cleanup, native=native, occurred_at="2026-11-30T00:00:00.123456Z"),
                ack=dict(identity, schema_version="endpoint_installation_event_ack_v1", state=action,
                    received_at="2026-11-30T00:00:01Z")))
            previous = event_id
        if fault == "standalone_wrong_ack":
            facts[2]["transaction_id"] = str(uuid4())
        if fault == "standalone_unlinked_ack":
            facts[2]["event"]["previous_event_id"] = str(uuid4())
        if fault == "standalone_missing_outer":
            del facts[1]["native"]
        if fault == "standalone_outer_native":
            facts[1]["native"]["msi_sha256"] = "f"*64
        if fault == "standalone_outer_action":
            facts[1]["action"] = "installed"
        if fault == "standalone_removed_tx":
            facts[1]["transaction_id"] = str(uuid4())
        if fault == "standalone_reused_tx":
            facts[1]["transaction_id"] = facts[0]["transaction_id"]
            facts[1]["event"]["event_id"] = str(uuid5(namespace, f"{facts[1]['transaction_id']}:removed"))
            facts[1]["ack"]["event_id"] = facts[1]["event"]["event_id"]
            facts[2]["event"]["previous_event_id"] = facts[1]["event"]["event_id"]
        if fault == "standalone_ack_schema":
            facts[1]["ack"]["schema_version"] = "wrong"
        if fault == "standalone_current_ack":
            facts[2]["ack"]["sequence"] = 5
        write(journal, dict(schema_version=1, facts=facts))

    command = r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$token = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:TEST_LAB_COLLECTOR,[ref]$token,[ref]$errors)
if ($errors) { throw 'Collector parse failed' }
foreach ($definition in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
function Assert-LocalFile {}
function Get-Process {
    param($Id)
    if ($Id -eq 1234 -and $env:TEST_LAB_FAULT -eq 'live_owner') {
        @{StartTime=[DateTime]::FromFileTimeUtc(134000000000000000)}
    }
}
$state = $env:TEST_LAB_STATE
$agent = $state
$agentData = $state
$release = @{version='3.2.277';msi=('2'*64);revision=('3'*40);product=$env:TEST_LAB_PRODUCT;msi_tree=$env:TEST_LAB_MSI_TREE}
try { Assert-IdleNativeState $release }
catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"""
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, timeout=15, check=False,
        env={**os.environ, "TEST_LAB_COLLECTOR": str(SCRIPT), "TEST_LAB_STATE": str(state), "TEST_LAB_FAULT": fault or "",
            "TEST_LAB_PRODUCT": str(uuid4()) if fault == "wrong_successor" else product, "TEST_LAB_MSI_TREE": tree_hash(True)},
    )
    rejected = fault not in (None, "standalone")
    assert result.returncode == rejected, result.stderr
    if rejected:
        assert result.stderr.strip() == "lab_source_native_state_active"
    assert not result.stdout.strip()
