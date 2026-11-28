# Static entry functions for one signed Lab machine and assignment.
function Assert-Lab205Identity {
    Assert-System
    if ((Get-CimInstance Win32_ComputerSystemProduct).UUID -ine $script:Lab205Machine) {
        throw 'LAB_MACHINE_UNVERIFIED'
    }
    $identityPath = Join-Path $script:AgentData 'enrollment-identity.json'
    Assert-PrivateLeaf $identityPath
    $identity = Read-BoundedJson $identityPath 65536
    if ($identity.device_id -cne 'd002b2e1-50fa-427f-bcfd-f687cfe7b3f8') {
        throw 'LAB_DEVICE_UNVERIFIED'
    }
}

function Get-Lab205Adapter {
    $up = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object Status -eq 'Up')
    $nic = @($up | Where-Object { $_.MacAddress -ieq $script:Lab205Adapter })
    if ($nic.Count -ne 1) { throw 'LAB_NETWORK_UNVERIFIED' }
    $others = @($up | Where-Object { $_.MacAddress -ine $script:Lab205Adapter })
    if ($others.Count) {
        foreach ($adapter in $others) {
            if ($adapter.ifIndex -eq $nic[0].ifIndex -or $adapter.Hidden -ne $true -or $adapter.Virtual -ne $true -or $adapter.HardwareInterface -ne $false -or
                $adapter.MacAddress -or $adapter.InterfaceDescription -cnotin @('WAN Miniport (IP)','WAN Miniport (IPv6)','WAN Miniport (Network Monitor)')) {
                throw 'LAB_NETWORK_UNVERIFIED'
            }
        }
        $indices = @($others | ForEach-Object { $_.ifIndex })
        $ipState = @(Get-NetIPAddress -IncludeAllCompartments -ErrorAction Stop) +
            @(Get-NetRoute -IncludeAllCompartments -ErrorAction Stop) +
            @(Get-NetIPInterface -IncludeAllCompartments -ErrorAction Stop)
        if (@($ipState | Where-Object { $_.InterfaceIndex -in $indices }).Count) { throw 'LAB_NETWORK_UNVERIFIED' }
    }
    return $nic[0]
}

function Assert-Lab205Network {
    $index = (Get-Lab205Adapter).ifIndex
    $ips = @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4)
    if ($ips.Count -ne 1 -or $ips[0].IPAddress -cne '198.19.97.97' -or $ips[0].PrefixLength -ne 24) {
        throw 'LAB_NETWORK_UNVERIFIED'
    }
    if (@(Get-NetRoute -PolicyStore ActiveStore | Where-Object {
        $_.DestinationPrefix -in @('0.0.0.0/0','::/0') -or
        ($_.InterfaceIndex -eq $index -and $_.NextHop -notin @('0.0.0.0','::'))
    }).Count) { throw 'LAB_NETWORK_UNVERIFIED' }
    $addresses = @([Net.Dns]::GetHostAddresses('endpoint.sosnadmin.local'))
    if ($addresses.Count -ne 1 -or $addresses[0].IPAddressToString -cne '198.19.97.1') {
        throw 'LAB_NETWORK_UNVERIFIED'
    }
    $ca = Join-Path $script:AgentData 'endpoint-ca.crt'
    Assert-PrivateLeaf $ca
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($ca)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $caHash = [BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-','') }
    finally { $sha.Dispose(); $cert.Dispose() }
    if ($caHash -cne '5525ECCF01536B7F0436D96500C663F7A58EDAC463F00F0FB34A59DD8B3250BE') {
        throw 'LAB_NETWORK_UNVERIFIED'
    }
    $origin = Join-Path $script:AgentData 'endpoint-origin'
    Assert-PrivateLeaf $origin
    if ((Get-Content -LiteralPath $origin -Raw).Trim() -cne 'https://endpoint.sosnadmin.local') {
        throw 'LAB_NETWORK_UNVERIFIED'
    }
}

function Read-Lab205JobScope([switch]$RequireExit21) {
    $assignment = $script:Lab205Assignment
    $attempt = $script:Lab205Attempt
    $operation = $script:Lab205Operation
    $setupHash = 'e4acd9c00630b1c468a1b4d8ab1db07134d9160fa07b3cd3036f6c51692bef4a'
    $root = Get-JobRoot $assignment
    Assert-AdministrativePath $script:StateRoot
    Assert-AdministrativePath $root
    $job = Read-AdministrativeRecord (Join-Path $root 'job.json')
    if ($job.assignment_id -cne $assignment -or $job.attempt_id -cne $attempt -or
        $job.device_id -cne 'd002b2e1-50fa-427f-bcfd-f687cfe7b3f8') {
        throw 'LAB_JOB_BINDING_UNVERIFIED'
    }
    if ($RequireExit21 -and (($job.native_exit -isnot [int] -and $job.native_exit -isnot [long]) -or
        $job.native_exit -ne 21 -or !$job.native_ended)) { throw 'LAB_OUTER_21_UNVERIFIED' }
    if ($job.native_started -isnot [bool] -or !$job.native_started -or !$job.native_created) { throw 'LAB_JOB_BINDING_UNVERIFIED' }
    $active = Read-AdministrativeRecord (Join-Path $script:StateRoot 'active.json')
    if ($active.assignment_id -cne $assignment) { throw 'LAB_JOB_BINDING_UNVERIFIED' }
    $release = $job.release
    if ($job.before.foundation.version -cne '3.2.192' -or
        $job.before.foundation.package_sha256 -cne '32d3888e7ee1ddbe15dc262200ac4365ea3279cbd52bab02077d0dde5e6ae1ff' -or
        $release.schema_version -cne 'windows_setup_release_v1' -or $release.version -cne '3.2.205' -or
        $release.sha256 -cne $setupHash -or $release.msi_sha256 -cne '689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f' -or
        $release.source_revision -cne 'f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649') {
        throw 'LAB_RELEASE_BINDING_UNVERIFIED'
    }
    $stage = Read-AdministrativeRecord (Join-Path $script:InstallerState 'staged-update.json') -PublicState
    if ($stage.binding.operation_id -cne $operation) { throw 'LAB_NATIVE_COMPLETION_UNVERIFIED' }
    $setup = Join-Path $root 'Setup.exe'
    Assert-AdministrativePath $setup
    return @{job=$job; setup=$setup; stage=$stage; operation=$operation; setupHash=$setupHash}
}

function Read-Lab205VerifiedJob {
    $scope = Read-Lab205JobScope -RequireExit21
    $job = $scope.job
    $operation = $scope.operation
    $stage = $scope.stage
    $setup = $scope.setup
    $grant = Read-AdministrativeRecord (Join-Path $script:InstallerState "transactions/$operation/native-continuation-grant.json")
    $pin = [IO.File]::Open($setup,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        Assert-SignedFile $setup $scope.setupHash
        $after = Read-SetupPreflight $setup
        if (!(Test-RecoveredTargetBinding $job $after -RequireAdoption)) { throw 'LAB_NATIVE_COMPLETION_UNVERIFIED' }
        return @{job=$job;after=$after;setup=$setup;pin=$pin;target=$stage.binding.new_release;operation=$operation;
            binding=(Get-SetupCanonicalHash @($stage,$grant))}
    } catch { $pin.Dispose(); throw }
}

function Get-Lab205BoundFact($context) {
    Get-Lab205ExistingInstallationFact -InstallerState $script:InstallerState -OperationId $context.operation `
        -DeviceId $context.job.device_id -Target $context.target
}

function Invoke-Lab205Notification($setup) {
    # This exact published Setup handles notification mode before normal Setup arguments.
    $p = Start-Process -FilePath $setup -ArgumentList '--installation-events-deliver' -WindowStyle Hidden -PassThru
    try {
        if (!$p.WaitForExit(30000)) { throw 'LAB_DELIVERY_OUTCOME_PENDING' }
    } finally { $p.Dispose() }
}

function Get-Lab205StockTask {
    $installed = Read-AdministrativeRecord (Join-Path $script:StateRoot 'client.json')
    $hash = '16ce7040656edbc8e3e62df5af96c4e5b46e92b83e69cd3f32d22e4eb8186ce0'
    if ($installed.client_version -cne '1.0.11' -or $installed.script_sha256 -ine $hash) {
        throw 'LAB_INSTALLED_OBSERVER_INCOMPATIBLE'
    }
    $file = Join-Path $script:ClientRoot '1.0.11\EndpointSetupUpdater.ps1'
    Assert-AdministrativePath $file
    Assert-SignedFile $file $hash
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $task = $scheduler.GetFolder('\').GetTask($script:TaskName)
    $definition = $task.Definition
    $action = $definition.Actions.Item(1)
    $powershell = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy AllSigned -File "'+$file+'" -Mode Run'
    if ($task.Path -cne ('\'+$script:TaskName) -or !$task.Enabled -or
        $definition.Actions.Count -ne 1 -or $action.Path -ine $powershell -or
        $action.Arguments -cne $arguments -or $definition.Principal.UserId -notin @('SYSTEM','S-1-5-18') -or
        $definition.Principal.LogonType -ne 5 -or $definition.Principal.RunLevel -ne 1) {
        throw 'LAB_INSTALLED_OBSERVER_INCOMPATIBLE'
    }
    return $task
}

function Wait-Lab205StockPresence {
    $previous = (Get-Lab205StockTask).LastRunTime
    $script:Lab205Mutex.ReleaseMutex()
    $script:Lab205MutexHeld = $false
    $releasedAt = [DateTime]::UtcNow
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt 95) {
        Start-Sleep -Seconds 2
        $task = Get-Lab205StockTask
        if ($task.LastRunTime -gt $previous -and $task.LastRunTime.ToUniversalTime() -gt $releasedAt -and
            $task.State -eq 3 -and $task.LastTaskResult -eq 0) { break }
    }
    if ($clock.Elapsed.TotalSeconds -ge 95) { throw 'LAB_INSTALLED_OBSERVER_NOT_FRESH' }
    try { $script:Lab205MutexHeld = $script:Lab205Mutex.WaitOne(10000) }
    catch [Threading.AbandonedMutexException] { $script:Lab205MutexHeld = $true }
    if (!$script:Lab205MutexHeld) { throw 'LAB_OBSERVER_BUSY' }
}

function Get-Lab205Companions($job) {
    $context = @{assignment_id=$job.assignment_id; native_exit=$job.native_exit
        release=$job.release; companions=@(Get-CompanionSessions)}
    if (!$context.companions.Count) { throw 'LAB_COMPANIONS_UNVERIFIED' }
    foreach ($session in $context.companions) {
        $expected = if ($session.name -ceq 'EndpointAgentTray.exe') { $job.release.tray_sha256 }
                    elseif ($session.name -ceq 'EndpointUserSensor.exe') { $job.release.sensor_sha256 }
        if (!$expected -or $session.sha256 -cne $expected) { throw 'LAB_COMPANIONS_UNVERIFIED' }
    }
    $evidence = @(Get-CompanionEvidence $context)
    if (!@($evidence | Where-Object name -ceq 'EndpointUserSensor.exe').Count) { throw 'LAB_COMPANIONS_UNVERIFIED' }
    # CIM returns ProcessId as UInt32. Preserve its full value for the receipt's integer serializer.
    foreach ($row in $evidence) {
        if ($row.pid -is [uint32]) { $row.pid = [long]$row.pid }
    }
    return @{context=$context; digest=(Get-SetupCanonicalHash $evidence)}
}

function Assert-Lab205HeldJob($job,[switch]$CollectOnly) {
    if ($job.phase -ceq 'recovery_required') {
        if ($null -eq $job.report) { return }
        $report = $job.report
        if ($CollectOnly -and $report.attempt_id -ceq $job.attempt_id -and $report.phase -ceq 'recovery_required' -and
            $report.safe_code -ceq 'native_exit_requires_recovery' -and $null -eq $report.proof -and
            (($report.PSObject.Properties.Name | Sort-Object) -join ',') -ceq 'attempt_id,phase,proof,safe_code') { return }
    }
    throw 'LAB_PROVIDER_BINDING_UNVERIFIED'
}

function Assert-Lab205ProviderJob($job,[switch]$CollectOnly) {
    $remote = Invoke-EndpointJson 'GET' ('/agent/v1/setup-updates/assignments/'+$job.assignment_id+'/status')
    if ($remote.assignment_id -cne $job.assignment_id -or $remote.attempt_id -cne $job.attempt_id) {
        throw 'LAB_PROVIDER_BINDING_UNVERIFIED'
    }
    if ($remote.phase -ceq 'failed') { throw 'LAB_PROVIDER_TERMINAL_READBACK_REQUIRED' }
    if ($remote.phase -cne 'recovery_required') { throw 'LAB_PROVIDER_BINDING_UNVERIFIED' }
    Assert-Lab205HeldJob $job -CollectOnly:$CollectOnly
}

function Get-Lab205JournalDigest($job) {
    $path = Join-Path (Get-JobRoot $job.assignment_id) 'job.json'
    Assert-AdministrativePath $path
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
}

function Invoke-Lab205Completion($context,$ack,[switch]$CollectOnly) {
    $null = Get-Lab205StockTask
    $job = $context.job
    Assert-Lab205HeldJob $job -CollectOnly:$CollectOnly
    $private = Compare-PrivateSnapshot $job.private_before (Get-PrivateSnapshot)
    foreach ($role in @($private.credential,$private.identity,$private.origin,$private.ca)) {
        if ($role -isnot [bool] -or !$role) { throw 'LAB_PRIVATE_CONTINUITY_UNVERIFIED' }
    }
    $companions = Get-Lab205Companions $job
    $observedJob = Get-Lab205JournalDigest $job
    if ($CollectOnly) {
        # Stock .205 posts hello before retrying its queued, rejected progress report.
        # Leave it free to report normal presence throughout the read-only observation.
        $script:Lab205Mutex.ReleaseMutex()
        $script:Lab205MutexHeld = $false
    }
    $soak = Observe-InstalledRuntime $job $job.release.version $companions.context -ObservationOnly
    if (!(Test-RecoveredTargetSoak $soak)) { throw 'LAB_SOAK_UNVERIFIED' }
    if ($CollectOnly) {
        try { $script:Lab205MutexHeld = $script:Lab205Mutex.WaitOne(75000) }
        catch [Threading.AbandonedMutexException] { $script:Lab205MutexHeld = $true }
        if (!$script:Lab205MutexHeld) { throw 'LAB_OBSERVER_BUSY' }
    } else { Wait-Lab205StockPresence }

    Assert-Lab205Identity
    Assert-Lab205Network
    $fresh = Read-Lab205VerifiedJob
    try {
        if ((Get-Lab205JournalDigest $fresh.job) -cne $observedJob -or $fresh.binding -cne $context.binding) {
            throw 'LAB_JOB_CHANGED_AFTER_SOAK'
        }
        $confirmed = Get-Lab205BoundFact $fresh
        if ($confirmed.status -cne 'acknowledged' -or $confirmed.event_id -cne $ack.event_id -or
            $confirmed.generation_id -cne $ack.generation_id -or $confirmed.sequence -ne $ack.sequence) {
            throw 'LAB_EVENT_IDENTITY_CHANGED'
        }
        if ((Get-Lab205Companions $fresh.job).digest -cne $companions.digest) { throw 'LAB_COMPANIONS_UNVERIFIED' }
        $proof = New-NativeProof $fresh.job $fresh.after 'accepted' $fresh.job.native_exit $true
        $proof.soak = $soak
        if (!(Test-NativeProofHealthy $proof)) { throw 'LAB_NATIVE_COMPLETION_UNVERIFIED' }
        Initialize-EndpointClient
        if ($script:DeviceId -cne $fresh.job.device_id -or $script:Origin -cne 'https://endpoint.sosnadmin.local') {
            throw 'LAB_PROVIDER_BINDING_UNVERIFIED'
        }
        Assert-Lab205ProviderJob $fresh.job -CollectOnly:$CollectOnly
        if ($CollectOnly) {
            return [ordered]@{
                status='verified'; code='LAB_RECOVERY_PROOF_COLLECTED'
                assignment_id=$fresh.job.assignment_id; operation_id=$fresh.operation; device_id=$fresh.job.device_id
                observed_at=[DateTime]::UtcNow.ToString('o'); event_id=$confirmed.event_id
                report=[ordered]@{attempt_id=$fresh.job.attempt_id;phase='failed';safe_code='native_failed_target_recovered';proof=$proof}
            }
        }
        # Only the existing stock task publishes Observer presence. The provider
        # independently enforces the real signed Observer's TLS/WSS/sensor freshness.
        Send-Progress $fresh.job 'failed' $proof 'native_failed_target_recovered'
        if ($fresh.job.phase -cne 'failed' -or $fresh.job.report) { throw 'LAB_COMPLETION_UNCONFIRMED' }
    } finally { if ($fresh.pin) { $fresh.pin.Dispose() } }
}

function Invoke-Lab205Recovery([string]$mode) {
    if ($mode -ceq 'CaptureExit') {
        Assert-Lab205Network
        $scope = Read-Lab205JobScope
        if ($scope.job.phase -cnotin @('installing','recovery_required','verifying')) { throw 'LAB_JOB_BINDING_UNVERIFIED' }
        if ($null -eq $scope.job.native_exit) {
            if ($scope.job.native_ended -or !(Restore-RecordedNativeExit $scope.job $scope.setup)) { throw 'LAB_PROCESS_EXIT_UNVERIFIED' }
        }
        $record = (Read-Lab205JobScope).job
        if (($record.native_exit -isnot [int] -and $record.native_exit -isnot [long]) -or !$record.native_ended) { throw 'LAB_PROCESS_EXIT_UNVERIFIED' }
        return @{status='verified';code='LAB_PROCESS_EXIT_RECORDED';native_exit=$record.native_exit;native_ended=$record.native_ended}
    }
    $context = Read-Lab205VerifiedJob
    try {
        Assert-Lab205Network
        $before = Get-Lab205BoundFact $context
        if ($mode -ceq 'Verify') { return @{status='verified';code='LAB_BINDING_VERIFIED';event_status=$before.status} }
        if ($mode -cin @('Complete','CollectProof')) {
            if ($before.status -cne 'acknowledged') { throw 'LAB_EVENT_ACK_REQUIRED' }
            if ($mode -ceq 'CollectProof') { return Invoke-Lab205Completion $context $before -CollectOnly }
            Invoke-Lab205Completion $context $before
            return @{status='confirmed';code='LAB_COMPLETION_SUBMITTED'}
        }
        if ($mode -cne 'Deliver') { throw 'LAB_MODE_UNVERIFIED' }
        if ($before.status -cne 'acknowledged') {
            if ($before.status -cne 'pending') { throw 'LAB_EVENT_ACK_REQUIRED' }
            Invoke-Lab205Notification $context.setup
            $after = Get-Lab205BoundFact $context
            if ($after.event_id -cne $before.event_id -or $after.generation_id -cne $before.generation_id -or
                $after.sequence -ne $before.sequence) { throw 'LAB_EVENT_IDENTITY_CHANGED' }
            if ($after.status -cne 'acknowledged') { throw 'LAB_DELIVERY_OUTCOME_PENDING' }
        }
        return @{status='confirmed';code='LAB_EVENT_ACKNOWLEDGED';event_id=$before.event_id}
    } finally { if ($context.pin) { $context.pin.Dispose() } }
}
