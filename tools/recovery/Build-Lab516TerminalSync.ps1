[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$R4Path,
    [Parameter(Mandatory)][string]$TerminalReceipt,
    [Parameter(Mandatory)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'
$proofHelperHash = '9d78976588748a040199e08971e7cd3cfe3e04e21516acee1c04135ffaa1f294'
$r4Hash = '38ffe18f90416686c02b44f139c8362e76299d2143025c9247c5a30fdf716301'
# Exact receipt from the independent Lab517 provider readback after commit.
$receiptHash = '2e2734a487b197b1daa6f0ec7e142240d1c174afb76af59d1ad64cbe68ec8dc9'
function Read-PinnedLabBytes([string]$Path,[string]$Digest,[long]$Maximum) {
    $file = Get-Item -LiteralPath $Path
    if ($file.Length -gt $Maximum -or $Digest -cnotmatch '^[0-9a-f]{64}$') { throw 'LAB516_BUILD_DIGEST_MISMATCH' }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actual = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
    if ($bytes.Length -gt $Maximum -or $actual -cne $Digest) { throw 'LAB516_BUILD_DIGEST_MISMATCH' }
    return ,$bytes
}

$r4Bytes = Read-PinnedLabBytes $R4Path $r4Hash 524288
$receiptBytes = Read-PinnedLabBytes $TerminalReceipt $receiptHash 65536
# Match the serialized timestamp exactly on both Windows PowerShell and newer build hosts.
$jsonOptions = @{}
if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $jsonOptions.DateKind = 'String' }
$receipt = [Text.Encoding]::UTF8.GetString($receiptBytes).TrimStart([char]0xfeff) | ConvertFrom-Json @jsonOptions
$detail = $receipt.audit_details
$original = $receipt.original_report
function Test-ReceiptInteger($value,[int]$expected) {
    return ($value -is [int] -or $value -is [long]) -and $value -eq $expected
}
$uuid = '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
if ($receipt.schema_version -cne 'lab516_terminal_decision_v1' -or $receipt.audit_id -cnotmatch $uuid -or
    $receipt.audit_actor -cne 'pve1-vm517-root-platform-operator' -or $receipt.audit_action -cne 'setup_updates.lab517_attested_outer_exit' -or
    $receipt.database -cne 'endpoint_lab498' -or $receipt.provider_dmi -cne '61cf6da9-37fb-4966-9f09-84592c255111' -or
    $receipt.status -cne 'failed' -or $receipt.safe_code -cne 'native_failed_target_recovered' -or
    $receipt.original_hold_audit_id -cne '2d7e45f9-ed7c-44a5-8501-b4a05e28178c' -or
    !(Test-ReceiptInteger $receipt.installation_event_rows 2) -or
    $receipt.witnessed_wss.connected -isnot [bool] -or !$receipt.witnessed_wss.connected -or
    $receipt.witnessed_wss.connection_id -cnotmatch $uuid -or
    $detail.assignment_id -cne 'f6fbdc8e-0aaa-496b-96db-a2433bae174e' -or
    $detail.attempt_id -cne '7fb5ccc4-29b5-4900-b8d5-d98eee7b65c1' -or
    $detail.device_id -cne 'd002b2e1-50fa-427f-bcfd-f687cfe7b3f8' -or
    $detail.operation_id -cne '234f6123-683b-416a-a937-b116ad8c646e' -or
    $detail.event_id -cne 'a14037b3-45bd-5482-8c28-f44ccba3d53d' -or
    $detail.generation_id -cne '03ea662f-483c-5610-bd24-0eb01f3c80e5' -or
    !(Test-ReceiptInteger $detail.sequence 2) -or
    !(Test-ReceiptInteger $detail.native_msi_exit 0) -or
    !(Test-ReceiptInteger $detail.outer_exit 21) -or
    $detail.previous_safe_code -cne 'setup_outcome_unknown' -or $detail.terminal_safe_code -cne $receipt.safe_code -or
    $detail.witness_sha256 -cne '005a1052aeefc29172e017c257579cd8275c620ff370311ba8f0020ac8078bfc' -or
    $detail.capture_sha256 -cne 'bdbde9d953cad6064a4f5834f9017b71cf09e39fd87834516eb6a32fcbf7c29c' -or
    $detail.helper_sha256 -cne $proofHelperHash -or $detail.proof_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
    $original.attempt_id -cne $detail.attempt_id -or $original.phase -cne 'recovery_required' -or
    $original.safe_code -cne $detail.previous_safe_code -or $null -ne $original.proof -or
    $receipt.native_ended -cne '2026-11-28T12:49:27.4648298Z' -or
    [DateTimeOffset]::Parse($receipt.finished_at) -le [DateTimeOffset]::Parse($receipt.native_ended)) {
    throw 'LAB516_TERMINAL_RECEIPT_UNVERIFIED'
}

$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString($r4Bytes).TrimStart([char]0xfeff),[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw 'LAB516_R4_SYNTAX_INVALID' }
$names = @(
    'Assert-AdministrativePath','Assert-NoReparse','Assert-PrivateLeaf','Assert-SignedFile',
    'Assert-System','Assert-Lab205FactSecurity','Assert-Lab205FactShape','Assert-Lab205Identity',
    'Assert-Lab205Network','Get-JobRoot','Get-Lab205Adapter','Get-Lab205BoundFact','Get-Lab205ExistingInstallationFact',
    'Get-Lab205FactTimestamp','Get-Lab205StockTask','Get-Lab205Uuid5','Initialize-AuthenticodeTimestamp',
    'Initialize-EndpointClient','Initialize-FileEvidence','Invoke-EndpointJson','New-ClientMutexSecurity','New-EndpointRequest',
    'Read-AdministrativeRecord','Read-BoundedJson','Read-BoundedResponse','Read-Lab205FactRecord',
    'Read-Lab205JobScope','Save-Job','Test-CoreOrNativeBusy','Test-NativeAuthenticodeTimestamp','Write-PrivateJson'
)
$definitions = @{}
$globals = @()
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) {
        if ($definitions.ContainsKey($statement.Name)) { throw 'LAB516_DUPLICATE_FUNCTION' }
        $definitions[$statement.Name] = $statement
    } elseif ($statement -is [Management.Automation.Language.AssignmentStatementAst] -and
        $statement.Left -is [Management.Automation.Language.VariableExpressionAst] -and
        $statement.Left.VariablePath.UserPath -cin @('script:Publisher','script:Origin','script:ProgramFiles','script:ProgramData',
           'script:AgentRoot','script:AgentData','script:InstallerState','script:ClientRoot','script:StateRoot','script:TaskName',
           'script:Lab205Machine','script:Lab205Adapter','script:Lab205Assignment','script:Lab205Attempt','script:Lab205Operation')) {
        $globals += $statement.Extent.Text
    }
}
if ($globals.Count -ne 15) { throw 'LAB516_GLOBALS_MISSING' }
$definitionsText = foreach ($name in $names) {
    $definition = $definitions[$name]
    if (!$definition) { throw ('LAB516_FUNCTION_MISSING '+$name) }
    foreach ($call in $definition.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true)) {
        $called = $call.GetCommandName()
        if ($called -and $definitions.ContainsKey($called) -and $called -notin $names) {
            throw ('LAB516_DEPENDENCY_NOT_ALLOWLISTED '+$called)
        }
    }
    $definition.Extent.Text
}

# Embed the exact operator receipt as data and no runtime parameter.
$config = @'
$receipt = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__RECEIPT__')).TrimStart([char]0xfeff) | ConvertFrom-Json
$script:Decision = [pscustomobject]@{
    audit_id = $receipt.audit_id
    receipt_sha256 = '__DIGEST__'
    native_ended = $receipt.native_ended
    event_id = $receipt.audit_details.event_id
    generation_id = $receipt.audit_details.generation_id
    sequence = $receipt.audit_details.sequence
}
'@.Replace('__RECEIPT__',[Convert]::ToBase64String($receiptBytes)).Replace('__DIGEST__',$receiptHash)
$entry = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Lab516TerminalSync.ps1'))
$tail = @'
$mutex = $null; $held = $false; $script:Http = $null; $script:Credential = $null
try {
    if ($args.Count) { throw 'LAB516_RUNTIME_ARGUMENTS_UNSUPPORTED' }
    Assert-Lab205Identity
    Assert-NoReparse $PSCommandPath
    $drive = [IO.Path]::GetPathRoot($PSCommandPath)
    if ($drive -cnotmatch '^[A-Za-z]:\\$') { throw 'LAB516_ENTRY_PATH_UNVERIFIED' }
    $letter = $drive.Substring(0,2)
    $volume = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$letter'"
    if ($volume.DriveType -ne 5) { Assert-AdministrativePath $PSCommandPath }
    Assert-SignedFile $PSCommandPath $null
    [bool]$created = $false
    $mutex = [Threading.Mutex]::new($false,'Global\EndpointSetupUpdater-v1',[ref]$created,(New-ClientMutexSecurity))
    $acl = $mutex.GetAccessControl()
    $admin = @('S-1-5-18','S-1-5-32-544')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin $admin) { throw 'LAB516_MUTEX_UNVERIFIED' }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.IdentityReference.Value -cnotin $admin -or $rule.AccessControlType -ne 'Allow') {
            throw 'LAB516_MUTEX_UNVERIFIED'
        }
    }
    try { $held = $mutex.WaitOne(75000) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (!$held) { throw 'LAB516_OBSERVER_BUSY' }
    Sync-Lab516Terminal | ConvertTo-Json -Compress
} catch {
    $code = $_.Exception.Message
    if ($code -cnotmatch '^LAB(?:205|516)?_[A-Z_]{3,60}$') { $code = 'LAB516_VERIFICATION_UNAVAILABLE' }
    @{status='blocked';code=$code} | ConvertTo-Json -Compress
    exit 20
} finally {
    if ($script:Http) { $script:Http.Dispose() }; $script:Credential = $null
    if ($held) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
}
'@
$newline = [string][char]13+[char]10
$output = (@('$ErrorActionPreference = ''Stop''','$ProgressPreference = ''SilentlyContinue''') +
    $globals + $definitionsText + @($config,$entry,$tail)) -join ($newline+$newline)
[void][Management.Automation.Language.Parser]::ParseInput($output,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw 'LAB516_ARTIFACT_SYNTAX_INVALID' }
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$file = [IO.File]::Open($out,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try {
    $encoding = [Text.UTF8Encoding]::new($true)
    $bytes = $encoding.GetPreamble() + $encoding.GetBytes($output+$newline)
    $file.Write($bytes,0,$bytes.Length)
    $file.Flush($true)
} finally { $file.Dispose() }
