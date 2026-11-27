[CmdletBinding()]
param([switch]$CheckOnly)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-AdoptedTargetEvidence($job, $preflight, $scope, [string]$markerPath) {
    try {
        if ($job.assignment_id -cne $scope.assignment -or $job.attempt_id -cne $scope.attempt -or
            $job.phase -cne 'recovery_required' -or $job.native_exit -ne 21 -or
            $job.native_started -cne $true -or $job.native_stage -cne 'switching' -or
            $job.release.sha256 -cne $scope.target_sha256 -or (Test-CoreOrNativeBusy) -or
            (Assert-FullSetupSource $preflight $job.release) -cne 'ALREADY_CURRENT' -or
            $preflight.core.origin -cne 'msi') { return $false }

        $operation = $scope.operation
        if ($operation -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or
            $operation -ceq $job.previous_native_id -or
            (Test-Path -LiteralPath (Join-Path $script:InstallerState 'native-continuation.json'))) { return $false }
        $stagePath = Join-Path $script:InstallerState 'staged-update.json'
        $transaction = Join-Path $script:InstallerState ('transactions\' + $operation)
        $grantPath = Join-Path $transaction 'native-continuation-grant.json'
        $finishPath = Join-Path $transaction 'native-continuation-finished.json'
        foreach ($path in @($markerPath, $grantPath, $finishPath)) {
            Assert-AdministrativePath $path
        }
        $marker = Read-BoundedJson $markerPath 4096
        $stage = Read-AdministrativeRecord $stagePath -PublicState
        $grant = Read-BoundedJson $grantPath 32768
        $finish = Read-BoundedJson $finishPath 4096
        if (!$marker -or !$stage -or !$grant -or !$finish -or
            $marker.assignment_id -cne $scope.assignment -or $marker.attempt_id -cne $scope.attempt -or
            $marker.sha256 -cne $scope.target_sha256 -or
            $stage.schema_version -cne 'endpoint_windows_staged_update_v1' -or $stage.phase -cne 'accepted' -or
            $stage.binding.operation_id -cne $operation -or
            (Get-SetupCanonicalHash $stage) -cne $scope.stage_sha256 -or
            (Get-SetupCanonicalHash $stage.binding) -cne $stage.binding_sha256 -or
            $grant.schema_version -ne 1 -or $grant.transaction_id -cne $operation -or
            (Get-SetupCanonicalHash $grant) -cne $scope.grant_sha256 -or
            $finish.schema_version -ne 1 -or $finish.grant_sha256 -cne $scope.grant_sha256) { return $false }

        $start = [DateTimeOffset]::Parse($job.native_created).UtcDateTime
        $end = [DateTimeOffset]::Parse($job.native_ended).UtcDateTime
        $original = [DateTime]::FromFileTimeUtc([long]$stage.owner.created)
        $adopted = [DateTime]::FromFileTimeUtc([long]$grant.owner.created)
        $startedMarker = [DateTimeOffset]::Parse($marker.utc).UtcDateTime
        if ($startedMarker -gt $start -or ($start - $startedMarker).TotalSeconds -gt 60 -or
            $original -lt $start -or $original -gt $end -or $adopted -le $end -or
            $adopted -gt [DateTime]::UtcNow -or
            $stage.owner.sid -cne 'S-1-5-18' -or $grant.owner.sid -cne 'S-1-5-18' -or
            $stage.owner.elevated -cne $true -or $grant.owner.elevated -cne $true -or
            $stage.owner.hash -cnotmatch '^[0-9a-f]{64}$' -or $grant.owner.hash -cne $stage.owner.hash -or
            $grant.compound_plan_sha256 -cnotmatch '^[0-9a-f]{64}$') { return $false }

        foreach ($key in @('version', 'source_revision', 'package_sha256')) {
            if (!$job.before.foundation.$key -or $stage.binding.old_release.$key -cne $job.before.foundation.$key) {
                return $false
            }
        }
        foreach ($release in @($stage.binding.new_release, $grant.package)) {
            if ($release.version -cne $job.release.version -or $release.source_revision -cne $job.release.source_revision -or
                $release.package_sha256 -cne $job.release.msi_sha256) { return $false }
        }
        if ($stage.binding.candidate_version -cne $job.release.version -or
            $stage.binding.candidate_source_revision -cne $job.release.source_revision -or
            $stage.binding.candidate_tree_sha256 -cne $grant.selection.tree_sha256) { return $false }

        $attemptPattern = '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}'
        if ($grant.completion_relative -cnotmatch ('^transactions/' + $operation + '/attempts/(' + $attemptPattern + ')/completed\.json$')) {
            return $false
        }
        $nativeAttempt = $Matches[1]
        if ($grant.native_fence_relative -cne "children/$operation/$nativeAttempt/transaction.json") { return $false }
        $completionPath = Join-Path $script:InstallerState $grant.completion_relative
        $completion = Read-AdministrativeRecord $completionPath -PublicState
        if (!$completion -or (Get-SetupCanonicalHash $completion) -cne (Get-SetupCanonicalHash $grant.completion) -or
            $completion.transaction_id -cne $operation -or $completion.operation -cne 'install' -or
            $completion.phase -cne 'complete' -or $completion.startup_restored -cne $true -or
            $completion.package.version -cne $job.release.version -or
            $completion.package.source_revision -cne $job.release.source_revision -or
            $completion.package.sha256 -cne $job.release.msi_sha256) { return $false }

        $current = Join-Path $script:AgentRoot 'current.json'
        $previous = Join-Path $script:AgentRoot 'previous.json'
        $null = Read-AdministrativeRecord $current -PublicState
        if ((Get-FileHash -LiteralPath $current).Hash -ine $grant.selection.selected_sha256) { return $false }
        if (Test-Path -LiteralPath $previous) {
            $null = Read-AdministrativeRecord $previous -PublicState
            if ((Get-FileHash -LiteralPath $previous).Hash -ine $grant.selection.previous_sha256) { return $false }
        } elseif ($null -ne $grant.selection.previous_sha256) { return $false }
        return $true
    } catch {
        return $false
    }
}

# This signed auxiliary represents one reviewed recovery. The installed Observer
# owns its normal task, metadata and reported version throughout the operation.
$script:Scope = @{
    host = 'A2-OOG-N'
    device = '43b799df-4ed5-4a64-9b06-c537bf9f11b6'
    assignment = '26b7ce3d-60e8-4bce-a962-d553019493d7'
    attempt = '76658323-ff99-44a5-9a23-9e80a056924d'
    operation = 'e575a4c7-2d54-4588-aec0-9dfd6ebf4087'
    stage_sha256 = '230a7f8e41d1ed0d48c956beefa6eb77018d2a4fb1a65f400b8f2fd187906309'
    grant_sha256 = '43717c8162aab17aebf14afb782d449aef50e6cc124cf0e18b82fa1bf08d4e4e'
    target_sha256 = 'e4acd9c00630b1c468a1b4d8ab1db07134d9160fa07b3cd3036f6c51692bef4a'
    observer_sha256 = '16ce7040656edbc8e3e62df5af96c4e5b46e92b83e69cd3f32d22e4eb8186ce0'
}
$script:Publisher = '4D4C23389F5FF77BC4EB32044761019EAE8FB776'
$script:Origin = 'https://endpoint.sosnadmin.local'
$script:ProgramFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$script:ProgramData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$script:AgentRoot = Join-Path $script:ProgramFiles 'Endpoint Platform\Agent'
$script:AgentData = Join-Path $script:ProgramData 'Endpoint Platform\Agent'
$script:InstallerState = Join-Path $script:ProgramFiles 'Endpoint Platform\installer-state'
$script:ClientRoot = Join-Path $script:ProgramFiles 'EndpointPlatformSetupUpdater'
$script:StateRoot = Join-Path $script:ProgramData 'EndpointPlatformSetupUpdates'
$script:TaskName = 'EndpointSetupUpdater'
$script:ClientVersion = '1.0.11'
$script:Http = $null
$script:Credential = $null
$script:Stage = 'scope'
$observer = Join-Path $script:ClientRoot ($script:ClientVersion + '\EndpointSetupUpdater.ps1')
$observerPin = $null
$setupPin = $null
$mutex = $null
$held = $false

function Test-RecoveredTargetBinding($job, $after) {
    return Test-AdoptedTargetEvidence $job $after $script:Scope $script:NativeMarker
}

try {
    if ($env:COMPUTERNAME -ine $script:Scope.host) { throw 'wrong_host' }
    $expectedPath = Join-Path $script:StateRoot 'maintenance\Resolve-AdoptedSetupHold-v3.ps1'
    if ($PSCommandPath -ine $expectedPath) { throw 'wrong_auxiliary_path' }
    $phase = 'observer'
    $observerPin = [IO.File]::Open($observer, 'Open', 'Read', 'Read')
    $signature = Get-AuthenticodeSignature -LiteralPath $observer
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne $script:Publisher -or
        (Get-FileHash -LiteralPath $observer).Hash -ine $script:Scope.observer_sha256) { throw 'observer_mismatch' }
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($observer, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'observer_parse_failed' }
    foreach ($definition in $ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
        if ($definition.Name -cne 'Test-RecoveredTargetBinding') { Invoke-Expression $definition.Extent.Text }
    }
    Assert-AdministrativePath $expectedPath
    Assert-AdministrativePath $observer
    Assert-SignedFile $expectedPath $null
    Assert-SignedFile $observer $script:Scope.observer_sha256
    $metadataPath = Join-Path $script:StateRoot 'client.json'
    Assert-AdministrativePath $metadataPath
    $metadata = Read-BoundedJson $metadataPath 4096
    $task = Get-ScheduledTask -TaskName $script:TaskName -TaskPath '\'
    $expectedAction = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy AllSigned -File "' + $observer + '" -Mode Run'
    $principal = $task.Principal.UserId
    if ($principal -notmatch '^S-1-') {
        $principal = [Security.Principal.NTAccount]::new($principal).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    $expectedPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if ($metadata.client_version -cne $script:ClientVersion -or $metadata.script_sha256 -cne $script:Scope.observer_sha256 -or
        @($task.Actions).Count -ne 1 -or $task.Actions.Arguments -cne $expectedAction -or
        $task.Actions.Execute -ine $expectedPowerShell -or $principal -cne 'S-1-5-18') { throw 'observer_registration_mismatch' }

    if (!$CheckOnly) {
        $phase = 'mutex'
        Assert-System
        [bool]$created = $false
        $mutex = [Threading.Mutex]::new($false, 'Global\EndpointSetupUpdater-v1', [ref]$created, (New-ClientMutexSecurity))
        $acl = $mutex.GetAccessControl()
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544')) {
            throw 'client_mutex_unsafe'
        }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.IdentityReference.Value -cnotin @('S-1-5-18','S-1-5-32-544') -or $rule.AccessControlType -ne 'Allow') {
                throw 'client_mutex_unsafe'
            }
        }
        try { $held = $mutex.WaitOne(45000) } catch [Threading.AbandonedMutexException] { $held = $true }
        if (!$held) { throw 'observer_busy' }
    }

    $phase = 'evidence'
    $identity = Read-BoundedJson (Join-Path $script:AgentData 'enrollment-identity.json') 65536
    if ($identity.device_id -cne $script:Scope.device) { throw 'wrong_device' }
    $script:DeviceId = $identity.device_id
    $jobRoot = Get-JobRoot $script:Scope.assignment
    $active = Get-ActiveJob
    $jobPath = Join-Path $jobRoot 'job.json'
    $script:NativeMarker = Join-Path $jobRoot 'native-started.json'
    $setup = Join-Path $jobRoot 'Setup.exe'
    foreach ($path in @($jobPath, $script:NativeMarker, $setup)) { Assert-AdministrativePath $path }
    $setupPin = [IO.File]::Open($setup, 'Open', 'Read', 'Read')
    Assert-SignedFile $setup $script:Scope.target_sha256
    if (!$active -or $active.report -or $active.release.version -cne '3.2.205') { throw 'wrong_active_hold' }
    $preflight = Read-SetupPreflight $setup
    if (!(Test-RecoveredTargetBinding $active $preflight)) { throw 'adopted_target_unverified' }
    $private = Compare-PrivateSnapshot $active.private_before (Get-PrivateSnapshot)
    if (!$private.credential -or !$private.identity -or !$private.origin -or !$private.ca) { throw 'private_evidence_changed' }
    if ($CheckOnly) {
        '{"status":"reviewed_target_verified","native_exit":21,"observer":"1.0.11"}'
        exit 0
    }

    $phase = 'observation'
    Initialize-EndpointClient
    if ($script:DeviceId -cne $script:Scope.device -or $script:Origin -cne 'https://endpoint.sosnadmin.local') { throw 'wrong_authority' }
    $state = Invoke-EndpointJson 'GET' ('/agent/v1/setup-updates/assignments/' + $active.assignment_id + '/status')
    if ($state.phase -cne 'recovery_required') { throw 'server_hold_changed' }
    Complete-RecoveredTarget $active $setup $preflight
    if ($active.phase -cne 'failed' -or $active.report) { throw 'terminal_report_unconfirmed' }
    '{"status":"recovered_target_report_accepted","native_exit":21,"observer":"1.0.11"}'
    exit 0
} catch {
    $reason = $_.Exception.Message
    if ($reason -cnotmatch '^(wrong_host|wrong_auxiliary_path|observer_mismatch|observer_parse_failed|observer_registration_mismatch|client_mutex_unsafe|observer_busy|wrong_device|wrong_active_hold|adopted_target_unverified|private_evidence_changed|wrong_authority|server_hold_changed|terminal_report_unconfirmed|unsafe_owner|unsafe_administrative_acl|unsafe_reparse_path|artifact_signature_invalid|artifact_hash_mismatch)$') {
        $reason = 'check_failed'
    }
    [ordered]@{status='held';phase=$phase;reason=$reason;line=$_.InvocationInfo.ScriptLineNumber} | ConvertTo-Json -Compress
    exit 20
} finally {
    if ($script:Http) { $script:Http.Dispose() }
    $script:Credential = $null
    if ($held) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
    if ($setupPin) { $setupPin.Dispose() }
    if ($observerPin) { $observerPin.Dispose() }
}
