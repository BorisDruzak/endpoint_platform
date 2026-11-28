[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$ObserverSource,
    [string]$Assignment,
    [string]$Attempt,
    [string]$Operation,
    [ValidateSet('Lab497','Lab508')][string]$Environment = 'Lab497'
)
$ErrorActionPreference = 'Stop'
if (!$ObserverSource) { $ObserverSource = Join-Path $PSScriptRoot '../../packaging/windows/EndpointSetupUpdater.ps1' }
$provided = @('Assignment','Attempt','Operation' | Where-Object { $PSBoundParameters.ContainsKey($_) })
if (!$provided.Count) {
    if ($Environment -eq 'Lab508') { throw 'LAB_BUILD_SCOPE_REQUIRES_ALL_IDS' }
    $Assignment = 'c2153a16-af63-41c2-905b-62f751452f31'
    $Attempt = '4919d033-95fc-434f-8e43-ed0623e9aaba'
    $Operation = '626f49da-7be0-42fc-b983-8777fe7fe08f'
} elseif ($provided.Count -ne 3) { throw 'LAB_BUILD_SCOPE_REQUIRES_ALL_IDS' }
foreach ($id in @($Assignment,$Attempt,$Operation)) {
    if ($id -cnotmatch '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or [guid]$id -eq [guid]::Empty) {
        throw 'LAB_BUILD_SCOPE_INVALID'
    }
}

# This builder only copies static definitions from the reviewed Observer source.
$revision = '0e67b63f4e715581e1fd9e9969299d58a2829dd0'
$source = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $ObserverSource)).Replace("`r`n","`n")
$sha = [Security.Cryptography.SHA256]::Create()
try { $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($source))).Replace('-','').ToLowerInvariant() }
finally { $sha.Dispose() }
if ($digest -cne '632a3318f8673eb26b837868f5dea3307cb847d9be6f3d1be5dde68f9d92c37a') {
    throw 'LAB_OBSERVER_SOURCE_DIGEST_MISMATCH'
}
$names = @(
    'Assert-AdministrativePath','Assert-NoReparse','Assert-PrivateLeaf','Assert-SignedFile',
    'Assert-StagedOwnerDead','Assert-System','Compare-PrivateSnapshot',
    'ConvertTo-SetupCanonicalJson','Get-CompanionEvidence','Get-CompanionSessions','Get-JobRoot','Get-LiveSessionSid',
    'Get-LoggedOnUserSessions','Get-PrivateSnapshot','Get-SetupCanonicalHash',
    'Initialize-AuthenticodeTimestamp','Initialize-EndpointClient','Initialize-FileEvidence','Initialize-SessionIdentity',
    'Initialize-SetupPreflightProcess','Invoke-EndpointJson','New-ClientMutexSecurity','New-EndpointRequest',
    'New-NativeProof','Observe-InstalledRuntime','Read-AdministrativeRecord','Read-BoundedJson',
    'Read-BoundedResponse','Read-SetupPreflight','Save-Job','Send-Progress',
    'Test-AdoptedRecoveredTarget','Test-CoreOrNativeBusy','Test-NativeAuthenticodeTimestamp','Test-NativeProofHealthy',
    'Test-RecoveredTargetBinding','Test-RecoveredTargetSoak','Write-PrivateJson'
)
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw 'LAB_OBSERVER_SOURCE_INVALID' }
$definitions = @{}
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) {
        if ($definitions.ContainsKey($statement.Name)) { throw 'LAB_OBSERVER_DUPLICATE_FUNCTION' }
        $definitions[$statement.Name] = $statement
    }
}
$functions = foreach ($name in $names) {
    $definition = $definitions[$name]
    if (!$definition) { throw 'LAB_OBSERVER_FUNCTION_MISSING' }
    foreach ($call in $definition.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true)) {
        $called = $call.GetCommandName()
        if ($called -and $definitions.ContainsKey($called) -and $called -notin $names) {
            throw 'LAB_OBSERVER_DEPENDENCY_NOT_ALLOWLISTED'
        }
    }
    $definition.Extent.Text
}
$head = @'
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Verify','Deliver','Complete')][string]$Mode)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:Publisher='4D4C23389F5FF77BC4EB32044761019EAE8FB776'
$script:Origin='https://endpoint.sosnadmin.local'
$script:ProgramFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$script:ProgramData=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$script:AgentRoot=Join-Path $script:ProgramFiles 'Endpoint Platform\Agent'
$script:AgentData=Join-Path $script:ProgramData 'Endpoint Platform\Agent'
$script:InstallerState=Join-Path $script:ProgramFiles 'Endpoint Platform\installer-state'
$script:ClientRoot=Join-Path $script:ProgramFiles 'EndpointPlatformSetupUpdater'
$script:StateRoot=Join-Path $script:ProgramData 'EndpointPlatformSetupUpdates'
$script:TaskName='EndpointSetupUpdater'
'@
$scope = @(
    ('$script:Lab205Assignment=''{0}''' -f $Assignment),
    ('$script:Lab205Attempt=''{0}''' -f $Attempt),
    ('$script:Lab205Operation=''{0}''' -f $Operation)
)
$tail = @'
$script:Lab205Mutex=$null; $script:Lab205MutexHeld=$false; $script:Http=$null; $script:Credential=$null
try {
    Assert-Lab205Identity
    Assert-NoReparse $PSCommandPath
    $drive = [IO.Path]::GetPathRoot($PSCommandPath)
    if ($drive -cnotmatch '^[A-Za-z]:\\$') { throw 'LAB_ENTRY_PATH_UNVERIFIED' }
    $driveID = $drive.Substring(0,2)
    $volume = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$driveID'"
    if ($volume.DriveType -ne 5) { Assert-AdministrativePath $PSCommandPath }
    Assert-SignedFile $PSCommandPath $null
    $security=New-ClientMutexSecurity
    [bool]$created=$false
    $script:Lab205Mutex=[Threading.Mutex]::new($false,'Global\EndpointSetupUpdater-v1',[ref]$created,$security)
    $acl=$script:Lab205Mutex.GetAccessControl()
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544')){throw 'LAB_MUTEX_UNVERIFIED'}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.IdentityReference.Value -cnotin @('S-1-5-18','S-1-5-32-544') -or $rule.AccessControlType -ne 'Allow'){
            throw 'LAB_MUTEX_UNVERIFIED'
        }
    }
    try{$script:Lab205MutexHeld=$script:Lab205Mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$script:Lab205MutexHeld=$true}
    if(!$script:Lab205MutexHeld){throw 'LAB_OBSERVER_BUSY'}
    Invoke-Lab205Recovery $Mode | ConvertTo-Json -Compress
} catch {
    $code = $_.Exception.Message
    if ($code -cne 'LAB_OUTER_21_UNVERIFIED' -and $code -cnotmatch '^LAB(?:205)?_[A-Z_]{3,60}$') {
        $code='LAB_VERIFICATION_UNAVAILABLE'
    }
    @{status='blocked';code=$code} | ConvertTo-Json -Compress
    exit 20
} finally {
    if($script:Http){$script:Http.Dispose()};$script:Credential=$null
    if($script:Lab205MutexHeld){$script:Lab205Mutex.ReleaseMutex()}
    if($script:Lab205Mutex){$script:Lab205Mutex.Dispose()}
}
'@
$entry = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Lab205Recovery.ps1'))
if ($Environment -eq 'Lab508') {
    # Change only the two literal guards for the independently isolated 508/509 pair.
    $identity = ".UUID -ine '50aade33-9abe-432c-82a7-a9bd9f1abda2'"
    $adapter = ".MacAddress -ine '02-93-97-00-00-97'"
    foreach ($anchor in @($identity,$adapter)) {
        if ([regex]::Matches($entry,[regex]::Escape($anchor)).Count -ne 1) {
            throw 'LAB_BUILD_PROFILE_ANCHOR_MISMATCH'
        }
    }
    $entry = $entry.Replace($identity,".UUID -ine '8f7d0f6e-65e0-43ea-97a6-76fced89796b'")
    $entry = $entry.Replace($adapter,".MacAddress -ine '02-93-98-00-00-08'")
}
$fact = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Lab205NativeFact.ps1'))
foreach ($fragment in @($fact,$entry)) {
    $ast = [Management.Automation.Language.Parser]::ParseInput($fragment,[ref]$tokens,[ref]$errors)
    if ($errors.Count -or $ast.ParamBlock) { throw 'LAB_ARTIFACT_SYNTAX_INVALID' }
    foreach ($statement in $ast.EndBlock.Statements) {
        if ($statement -isnot [Management.Automation.Language.FunctionDefinitionAst] -or
            $statement.Name -cnotmatch '^[A-Za-z]+-Lab205[A-Za-z0-9]+$' -or
            $definitions.ContainsKey($statement.Name)) {
            throw 'LAB_FRAGMENT_MUST_CONTAIN_ONLY_UNIQUE_STATIC_FUNCTIONS'
        }
        $definitions[$statement.Name] = $statement
    }
}
$output = (@("# Static Lab build from Observer $revision SHA-256 $digest",$head) + $scope + $functions + @($fact,$entry,$tail)) -join "`r`n`r`n"
[void][Management.Automation.Language.Parser]::ParseInput($output,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw 'LAB_ARTIFACT_SYNTAX_INVALID' }
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if (Test-Path -LiteralPath $out) { throw 'LAB_OUTPUT_ALREADY_EXISTS' }
[IO.File]::WriteAllText($out,$output+"`r`n",[Text.UTF8Encoding]::new($true))
