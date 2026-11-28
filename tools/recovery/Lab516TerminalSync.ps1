# Static functions included in the isolated Lab516 terminal-sync artifact.
function Assert-Lab516QueuedReport($report,$attempt) {
    Assert-Lab205FactShape $report @('attempt_id','phase','safe_code','proof')
    if ($report.attempt_id -cne $attempt -or $report.phase -cne 'recovery_required' -or
        $report.safe_code -cne 'native_exit_requires_recovery' -or $null -ne $report.proof) {
        throw 'LAB516_QUEUED_REPORT_UNVERIFIED'
    }
}

function Sync-Lab516Terminal {
    Assert-Lab205Identity
    Assert-Lab205Network
    $null = Get-Lab205StockTask
    $decision = $script:Decision
    $scope = Read-Lab205JobScope -RequireExit21
    $job = $scope.job
    if ($scope.operation -cne $script:Lab205Operation -or ($scope.stage.schema_version -cne 'endpoint_windows_staged_update_v1') -or
        $scope.stage.phase -cne 'accepted' -or (Test-CoreOrNativeBusy) -or
        (Test-Path -LiteralPath (Join-Path $script:InstallerState 'native-continuation.json')) -or
        (Get-Lab205FactTimestamp $job.native_ended) -ne (Get-Lab205FactTimestamp $decision.native_ended)) {
        throw 'LAB516_NATIVE_COMPLETION_UNVERIFIED'
    }
    $ack = Get-Lab205BoundFact @{job=$job;operation=$scope.operation;target=$scope.stage.binding.new_release}
    if ($ack.status -cne 'acknowledged' -or $ack.event_id -cne $decision.event_id -or
        $ack.generation_id -cne $decision.generation_id -or $ack.sequence -ne 2 -or $ack.sequence -ne $decision.sequence) {
        throw 'LAB516_ACK_UNVERIFIED'
    }
    Initialize-EndpointClient
    if ($script:DeviceId -cne $job.device_id -or $script:Origin -cne 'https://endpoint.sosnadmin.local') {
        throw 'LAB516_PROVIDER_BINDING_UNVERIFIED'
    }
    $remote = Invoke-EndpointJson 'GET' ('/agent/v1/setup-updates/assignments/'+$job.assignment_id+'/status')
    if ($remote.assignment_id -cne $job.assignment_id -or $remote.attempt_id -cne $job.attempt_id -or
        $remote.phase -cne 'failed') {
        throw 'LAB516_PROVIDER_BINDING_UNVERIFIED'
    }
    $archive = $job.PSObject.Properties['lab516_terminal_sync']
    if ($job.phase -ceq 'failed') {
        if ($null -ne $job.report -or !$archive) { throw 'LAB516_TERMINAL_ARCHIVE_UNVERIFIED' }
        Assert-Lab205FactShape $archive.Value @('audit_id','receipt_sha256','queued_report')
        if ($archive.Value.audit_id -cne $decision.audit_id -or $archive.Value.receipt_sha256 -cne $decision.receipt_sha256) {
            throw 'LAB516_TERMINAL_ARCHIVE_UNVERIFIED'
        }
        Assert-Lab516QueuedReport $archive.Value.queued_report $job.attempt_id
        return @{status='verified';code='LAB516_LOCAL_TERMINAL_ALREADY_SYNCED';assignment_id=$job.assignment_id;attempt_id=$job.attempt_id}
    }
    if ($job.phase -cne 'recovery_required' -or $archive) { throw 'LAB516_TERMINAL_ARCHIVE_UNVERIFIED' }
    Assert-Lab516QueuedReport $job.report $job.attempt_id
    $job | Add-Member -NotePropertyName lab516_terminal_sync -NotePropertyValue ([pscustomobject]@{
        audit_id=$decision.audit_id;receipt_sha256=$decision.receipt_sha256;queued_report=$job.report
    })
    $job.phase='failed'
    $job.report=$null
    if ([Text.Encoding]::UTF8.GetByteCount(($job | ConvertTo-Json -Depth 24)) -gt 65536) {
        throw 'LAB516_TERMINAL_ARCHIVE_TOO_LARGE'
    }
    Save-Job $job
    return @{status='verified';code='LAB516_LOCAL_TERMINAL_SYNCED';assignment_id=$job.assignment_id;attempt_id=$job.attempt_id}
}
