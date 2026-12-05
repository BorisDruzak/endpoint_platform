[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [ValidateSet("x64")]
    [string]$Platform = "x64",
    [string]$Version,
    [ValidateRange(1, 65535)]
    [int]$SetupRevision,
    [string]$RetainedSetupSha256,
    [string]$ExistingRecoveryWrapper,
    [Parameter(Mandatory)][string]$EndpointOrigin,
    [Parameter(Mandatory)][string]$EndpointCaFile,
    [string]$InitialRuntimeManifest,
    [string]$InitialRuntimeStageRoot,
    [string]$InitialRuntimeStageEvidence,
    [switch]$ApproveInitialRuntimeTransition,
    [switch]$ApproveInitialRuntimeSourceChange,
    [switch]$ReusePythonBuild,
    [string]$CodeSigningCertificateThumbprint,
    [string]$TimestampServer,
    [string]$ExistingMsi,
    [string]$ExistingMsiReleaseManifest,
    [string]$ExistingCoreArchive,
    [string]$WixBuildRoot
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-SemVerTriplet {
    param([Parameter(Mandatory)][string]$Value)
    if ($Value -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
        throw "Version must be a three-part numeric version suitable for MSI."
    }
}

function Resolve-SetupSourceVersion {
    param([Parameter(Mandatory)][string]$SourcePath, [string]$ExplicitVersion)
    $versionText = [IO.File]::ReadAllText($SourcePath)
    $match = [regex]::Match($versionText, 'AGENT_VERSION\s*=\s*"([^"]+)"')
    if (-not $match.Success) { throw "Could not read AGENT_VERSION." }
    $sourceVersion = $match.Groups[1].Value
    Assert-SemVerTriplet -Value $sourceVersion
    foreach ($component in $sourceVersion.Split('.')) {
        $number = 0
        if (-not [int]::TryParse($component, [ref]$number) -or $number -gt 65535) {
            throw "Setup version components must fit 16-bit PE VERSIONINFO fields."
        }
    }
    if ($ExplicitVersion) {
        Assert-SemVerTriplet -Value $ExplicitVersion
        if ($ExplicitVersion -ne $sourceVersion) {
            throw "Explicit Setup version must match source AGENT_VERSION."
        }
    }
    return $sourceVersion
}

function Write-SetupVersionResource {
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Path)
    $parts = @($Version.Split('.') | ForEach-Object { [int]$_ })
    # PE fixed fields have four 16-bit components; display strings use source triplet.
    $content = @"
VSVersionInfo(
    ffi=FixedFileInfo(
        filevers=($($parts[0]), $($parts[1]), $($parts[2]), 0),
        prodvers=($($parts[0]), $($parts[1]), $($parts[2]), 0),
        mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1,
        subtype=0x0, date=(0, 0),
    ),
    kids=[
        StringFileInfo([
            StringTable('040904B0', [
                StringStruct('CompanyName', 'Endpoint Platform'),
                StringStruct('FileDescription', 'Endpoint Agent Setup'),
                StringStruct('FileVersion', '$Version'),
                StringStruct('InternalName', 'EndpointAgentSetup'),
                StringStruct('OriginalFilename', 'EndpointAgentSetup.exe'),
                StringStruct('ProductName', 'Endpoint Agent'),
                StringStruct('ProductVersion', '$Version'),
            ]),
        ]),
        VarFileInfo([VarStruct('Translation', [1033, 1200])]),
    ],
)
"@
    [IO.File]::WriteAllText($Path, $content, [Text.UTF8Encoding]::new($false))
}

function Resolve-SetupReleaseId {
    param([string]$AgentVersion, [int]$Revision, [bool]$HasNativeMedia, [bool]$IsolatedOutput,
          [string]$RetainedSetupSha256)
    if ($Revision -eq 0) { return $AgentVersion }
    if (-not $HasNativeMedia) {
        throw 'A Setup revision requires the existing MSI, MSI manifest, and Core archive.'
    }
    if (-not $IsolatedOutput) {
        throw 'A Setup revision requires its own empty output directory.'
    }
    if ($RetainedSetupSha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw 'A Setup revision requires the original signed recovery EXE SHA-256.'
    }
    return "$AgentVersion-setup.$Revision"
}

function Resolve-SetupRecoveryWrapper {
    param([string]$Reviewed, [string]$Existing, [int]$Revision)
    if ($Revision -eq 0) { return $Reviewed }
    if ([string]::IsNullOrWhiteSpace($Existing)) {
        throw 'A Setup revision requires the original embedded recovery wrapper.'
    }
    $resolved = [IO.Path]::GetFullPath($Existing)
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        throw 'The original embedded recovery wrapper is unavailable.'
    }
    $original = [IO.File]::ReadAllText($resolved).Replace("`r`n", "`n")
    $current = [IO.File]::ReadAllText($Reviewed).Replace("`r`n", "`n")
    if ($original -cne $current) {
        throw 'The original recovery wrapper differs from reviewed source.'
    }
    return $resolved
}

function Assert-SetupSigningInputs {
    param([string]$Thumbprint, [string]$Timestamp)
    $hasSigner = -not [string]::IsNullOrWhiteSpace($Thumbprint)
    $hasTimestamp = -not [string]::IsNullOrWhiteSpace($Timestamp)
    if ($hasSigner -ne $hasTimestamp) {
        throw "Code-signing certificate and timestamp must be supplied together."
    }
    if (-not $hasSigner) { return }
    if ($Thumbprint -notmatch '^[A-Fa-f0-9]{40}$') {
        throw "Code-signing certificate thumbprint is invalid."
    }
    $timestampUri = $null
    if (
        -not [Uri]::TryCreate($Timestamp, [UriKind]::Absolute, [ref]$timestampUri) -or
        $timestampUri.Scheme -ne 'http' -or
        [string]::IsNullOrWhiteSpace($timestampUri.Host) -or
        $timestampUri.UserInfo -or $timestampUri.Fragment
    ) {
        throw "Authenticode timestamp server must be an absolute HTTP URI without user info or fragment."
    }
}

function Write-Utf8NoBom {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Content)
    [IO.File]::WriteAllText($Path, $Content, [Text.UTF8Encoding]::new($false))
}

function Assert-SecretFreeSetupArtifact {
    param([Parameter(Mandatory)][string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    $content = [Text.Encoding]::GetEncoding(28591).GetString($bytes)
    if ([regex]::IsMatch($content, '(?i)\b(?:ic|ec)_[0-9a-f]{32}\.[A-Za-z0-9_-]{43}\b')) {
        throw "Windows Setup artifact contains an enrollment bearer pattern."
    }
}

function Set-SetupAuthenticodeSignature {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Thumbprint,
        [string]$Timestamp
    )
    Assert-SetupSigningInputs -Thumbprint $Thumbprint -Timestamp $Timestamp
    if (-not $Thumbprint) { return }
    $certificate = Get-ChildItem -LiteralPath ("Cert:\\CurrentUser\\My\\" + $Thumbprint)
    if (-not $certificate -or -not $certificate.HasPrivateKey) {
        throw "Code-signing certificate is unavailable."
    }
    $parameters = @{
        LiteralPath = $Path
        Certificate = $certificate
        HashAlgorithm = 'SHA256'
        TimestampServer = $Timestamp
    }
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            $null = Set-AuthenticodeSignature @parameters
            break
        }
        catch {
            if ($attempt -eq 5 -or $_.Exception.Message -notmatch 'being used by another process') {
                throw
            }
            Start-Sleep -Milliseconds (1000 * $attempt)
        }
    }
    $verified = Get-AuthenticodeSignature -LiteralPath $Path
    if ($verified.Status -ne 'Valid') { throw "Authenticode signing failed." }
    if (-not $verified.TimeStamperCertificate) {
        throw "Authenticode timestamp failed."
    }
}

function Finalize-SetupMsiSignature {
    param([string]$Path, [string]$Thumbprint, [string]$Timestamp, [bool]$ReuseExisting)
    if (-not $ReuseExisting) {
        Set-SetupAuthenticodeSignature -Path $Path -Thumbprint $Thumbprint -Timestamp $Timestamp
        return
    }
    # Re-signing an already published MSI changes its package digest and breaks
    # equal-package reconciliation against the installed native authority.
    if (-not $Thumbprint) { return }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate -or
        $signature.SignerCertificate.Thumbprint -ine $Thumbprint) {
        throw 'Reused MSI must retain its valid timestamped publisher signature.'
    }
}

function Resolve-VerifiedExistingMsi {
    param(
        [Parameter(Mandatory)][string]$MsiPath,
        [Parameter(Mandatory)][string]$ReleaseManifestPath,
        [Parameter(Mandatory)][string]$ExpectedVersion
    )
    if (-not (Test-Path -LiteralPath $MsiPath -PathType Leaf)) {
        throw "Existing MSI is missing."
    }
    if (-not (Test-Path -LiteralPath $ReleaseManifestPath -PathType Leaf)) {
        throw "Existing MSI release manifest is missing."
    }
    try {
        $manifest = Get-Content -LiteralPath $ReleaseManifestPath -Raw | ConvertFrom-Json
    }
    catch {
        throw "Existing MSI release manifest is invalid."
    }
    $expectedProperties = @(
        'initial_runtime_tree_sha256', 'package_sha256', 'product_code',
        'schema_version', 'source_revision', 'version'
    )
    $actualProperties = @($manifest.PSObject.Properties.Name | Sort-Object)
    if (
        [string]::Join('|', $actualProperties) -ne [string]::Join('|', $expectedProperties) -or
        $manifest.schema_version -ne 'endpoint_windows_release_v1' -or
        [string]$manifest.version -ne $ExpectedVersion -or
        [string]$manifest.source_revision -notmatch '^[0-9a-f]{40}$' -or
        [string]$manifest.product_code -notmatch '^\{[0-9A-F-]{36}\}$' -or
        [string]$manifest.initial_runtime_tree_sha256 -notmatch '^[0-9a-f]{64}$' -or
        [string]$manifest.package_sha256 -notmatch '^[0-9a-f]{64}$'
    ) {
        throw "Existing MSI release manifest is invalid."
    }
    $actualSha256 = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha256 -ne [string]$manifest.package_sha256) {
        throw "Existing MSI SHA-256 does not match its release manifest."
    }
    return [pscustomobject]@{
        Path = [IO.Path]::GetFullPath($MsiPath)
        SourceCommit = [string]$manifest.source_revision
        PackageSha256 = $actualSha256
    }
}

Assert-SetupSigningInputs -Thumbprint $CodeSigningCertificateThumbprint -Timestamp $TimestampServer
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$packagingRoot = [IO.Path]::GetFullPath($PSScriptRoot)
$setupWrapperSource = Join-Path $PSScriptRoot 'Install-EndpointAgentCanary.ps1'
if (-not (Test-Path -LiteralPath $setupWrapperSource -PathType Leaf)) {
    throw "Windows Setup canary wrapper is missing."
}
$python = (Get-Command python -ErrorAction Stop).Source
$sourceCommit = (& git -C $repositoryRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$') {
    throw "Could not determine release source commit."
}
$Version = Resolve-SetupSourceVersion `
    -SourcePath (Join-Path $repositoryRoot 'pc_agent\version.py') `
    -ExplicitVersion $Version
$effectiveWixBuildRoot = if ($WixBuildRoot) {
    [IO.Path]::GetFullPath($WixBuildRoot)
} else {
    Join-Path ([IO.Path]::GetPathRoot($repositoryRoot)) "endpoint-platform-wix-build\$Configuration-$Platform"
}
$hasExistingMsi = -not [string]::IsNullOrWhiteSpace($ExistingMsi)
$hasExistingMsiManifest = -not [string]::IsNullOrWhiteSpace($ExistingMsiReleaseManifest)
if ($hasExistingMsi -ne $hasExistingMsiManifest) {
    throw "Existing MSI and release manifest must be supplied together."
}
$releaseId = Resolve-SetupReleaseId -AgentVersion $Version -Revision $SetupRevision `
    -HasNativeMedia ($hasExistingMsi -and -not [string]::IsNullOrWhiteSpace($ExistingCoreArchive)) `
    -IsolatedOutput (-not [string]::IsNullOrWhiteSpace($WixBuildRoot) -and -not (Test-Path -LiteralPath $effectiveWixBuildRoot)) `
    -RetainedSetupSha256 $RetainedSetupSha256
$recoveryWrapperSource = Resolve-SetupRecoveryWrapper -Reviewed $setupWrapperSource `
    -Existing $ExistingRecoveryWrapper -Revision $SetupRevision
if (-not (Test-Path -LiteralPath $EndpointCaFile -PathType Leaf)) {
    throw "Endpoint CA file is missing."
}
if (-not $EndpointOrigin.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
    throw "Endpoint origin must use HTTPS."
}

$msiParameters = @{
    Configuration = $Configuration
    Platform = $Platform
    Version = $Version
}
foreach ($optional in @(
    @{ name = 'InitialRuntimeManifest'; value = $InitialRuntimeManifest },
    @{ name = 'InitialRuntimeStageRoot'; value = $InitialRuntimeStageRoot },
    @{ name = 'InitialRuntimeStageEvidence'; value = $InitialRuntimeStageEvidence },
    @{ name = 'WixBuildRoot'; value = $WixBuildRoot },
    @{ name = 'CodeSigningCertificateThumbprint'; value = $CodeSigningCertificateThumbprint },
    @{ name = 'TimestampServer'; value = $TimestampServer }
)) {
    if ($optional.value) { $msiParameters[$optional.name] = $optional.value }
}
if ($ApproveInitialRuntimeTransition) { $msiParameters.ApproveInitialRuntimeTransition = $true }
if ($ApproveInitialRuntimeSourceChange) { $msiParameters.ApproveInitialRuntimeSourceChange = $true }
if ($ReusePythonBuild) { $msiParameters.ReusePythonBuild = $true }

if ($SetupRevision) {
    New-Item -ItemType Directory -Path $effectiveWixBuildRoot | Out-Null
}
$msiPath = Join-Path $effectiveWixBuildRoot "output\EndpointAgent-$Version-x64.msi"
$releaseRoot = Join-Path $effectiveWixBuildRoot 'releases'
New-Item -ItemType Directory -Path $releaseRoot -Force | Out-Null
$msiSourceCommit = $sourceCommit
if ($hasExistingMsi) {
    $verifiedExistingMsi = Resolve-VerifiedExistingMsi `
        -MsiPath $ExistingMsi `
        -ReleaseManifestPath $ExistingMsiReleaseManifest `
        -ExpectedVersion $Version
    New-Item -ItemType Directory -Path (Split-Path -Parent $msiPath) -Force | Out-Null
    Copy-Item -LiteralPath ([string]$verifiedExistingMsi.Path) -Destination $msiPath -Force
    $msiSourceCommit = [string]$verifiedExistingMsi.SourceCommit
    $releaseMsiManifestPath = Join-Path $releaseRoot "EndpointAgent-$Version-x64.release.json"
    if ([IO.Path]::GetFullPath($ExistingMsiReleaseManifest) -ne [IO.Path]::GetFullPath($releaseMsiManifestPath)) {
        Copy-Item -LiteralPath $ExistingMsiReleaseManifest -Destination $releaseMsiManifestPath -Force
    }
}
else {
    & (Join-Path $PSScriptRoot 'build-msi.ps1') @msiParameters
    if ($LASTEXITCODE -ne 0) { throw "MSI build failed." }
}
if (-not (Test-Path -LiteralPath $msiPath -PathType Leaf)) { throw "MSI output is missing." }
Finalize-SetupMsiSignature -Path $msiPath -Thumbprint $CodeSigningCertificateThumbprint -Timestamp $TimestampServer -ReuseExisting $hasExistingMsi
$releaseMsi = Join-Path $releaseRoot "EndpointAgent-$Version-x64.msi"
Copy-Item -LiteralPath $msiPath -Destination $releaseMsi -Force
$releaseMsiSha256 = (Get-FileHash -LiteralPath $releaseMsi -Algorithm SHA256).Hash.ToLowerInvariant()
$releaseMsiManifestPath = Join-Path $releaseRoot "EndpointAgent-$Version-x64.release.json"
if (-not (Test-Path -LiteralPath $releaseMsiManifestPath -PathType Leaf)) {
    throw "MSI release manifest is missing."
}
$releaseMsiManifest = Get-Content -LiteralPath $releaseMsiManifestPath -Raw | ConvertFrom-Json
$releaseMsiManifestProperties = @($releaseMsiManifest.PSObject.Properties.Name | Sort-Object)
$expectedMsiManifestProperties = @(
    'initial_runtime_tree_sha256', 'package_sha256', 'product_code',
    'schema_version', 'source_revision', 'version'
)
if (
    [string]::Join('|', $releaseMsiManifestProperties) -ne [string]::Join('|', $expectedMsiManifestProperties) -or
    [string]$releaseMsiManifest.schema_version -ne 'endpoint_windows_release_v1' -or
    [string]$releaseMsiManifest.version -ne $Version -or
    [string]$releaseMsiManifest.source_revision -notmatch '^[0-9a-f]{40}$' -or
    [string]$releaseMsiManifest.product_code -notmatch '^\{[0-9A-F-]{36}\}$' -or
    [string]$releaseMsiManifest.initial_runtime_tree_sha256 -notmatch '^[0-9a-f]{64}$' -or
    [string]$releaseMsiManifest.package_sha256 -notmatch '^[0-9a-f]{64}$'
) {
    throw "MSI release manifest is invalid."
}
if ($hasExistingMsi) {
    if ($releaseMsiSha256 -cne $verifiedExistingMsi.PackageSha256 -or
        $releaseMsiManifest.package_sha256 -cne $verifiedExistingMsi.PackageSha256 -or
        $releaseMsiManifest.source_revision -cne $verifiedExistingMsi.SourceCommit) {
        throw 'Copied MSI or manifest differs from the verified inputs.'
    }
} else {
    $releaseMsiManifest.package_sha256 = $releaseMsiSha256
    Write-Utf8NoBom $releaseMsiManifestPath ($releaseMsiManifest | ConvertTo-Json -Compress)
}
$msiSourceCommit = [string]$releaseMsiManifest.source_revision

$setupRoot = Join-Path $effectiveWixBuildRoot 'setup'
if (Test-Path -LiteralPath $setupRoot) {
    if ($SetupRevision) { throw 'The Setup revision workspace already exists.' }
    Remove-Item -LiteralPath $setupRoot -Recurse -Force
}
$payloadRoot = Join-Path $setupRoot 'payload'
$distRoot = Join-Path $setupRoot 'dist'
$workRoot = Join-Path $setupRoot 'work'
New-Item -ItemType Directory -Path $payloadRoot, $distRoot, $workRoot, $releaseRoot -Force | Out-Null
$setupMsi = Join-Path $payloadRoot 'EndpointAgent.msi'
$setupCoreArchive = Join-Path $payloadRoot 'EndpointCore.zip'
$setupRuntimeRoot = Join-Path $effectiveWixBuildRoot "staging/ProgramFiles/versions/$Version"
if (-not (Test-Path -LiteralPath $setupRuntimeRoot -PathType Container)) {
    if (-not $InitialRuntimeStageRoot) { throw 'Setup requires the exact MSI Core payload for online preparation.' }
    $setupRuntimeRoot = $InitialRuntimeStageRoot
}
if ($ExistingCoreArchive) {
    # Recompression changes ZIP timestamps. A reused native package must retain
    # its already published transport bytes, bound to the same full MSI tree.
    & python -m tools.release.verify_setup_core_archive --archive $ExistingCoreArchive `
        --runtime $setupRuntimeRoot --release $releaseMsiManifestPath
    if ($LASTEXITCODE -ne 0) { throw 'Existing Setup Core archive does not match the MSI runtime.' }
    Copy-Item -LiteralPath $ExistingCoreArchive -Destination $setupCoreArchive
    if ((Get-FileHash -LiteralPath $ExistingCoreArchive).Hash -cne (Get-FileHash -LiteralPath $setupCoreArchive).Hash) {
        throw 'Existing Setup Core archive changed during copy.'
    }
} else {
    & (Join-Path $PSScriptRoot 'build-update-zip.ps1') -RuntimeRoot $setupRuntimeRoot `
        -Version $Version -SourceRevision $msiSourceCommit -MinimumLauncherVersion $Version -OutputPath $setupCoreArchive
    if ($LASTEXITCODE -ne 0) { throw 'Setup Core archive build failed.' }
}
$setupCa = Join-Path $payloadRoot 'endpoint-ca.crt'
$setupConfig = Join-Path $payloadRoot 'setup-config.json'
$setupMsiReleaseManifest = Join-Path $payloadRoot 'EndpointAgent.release.json'
$setupRecoveryWrapper = Join-Path $payloadRoot 'Install-EndpointAgentCanary.ps1'
$setupVersionFile = Join-Path $setupRoot 'setup-version-info.txt'
Write-SetupVersionResource -Version $Version -Path $setupVersionFile
Copy-Item -LiteralPath $msiPath -Destination $setupMsi -Force
Copy-Item -LiteralPath $EndpointCaFile -Destination $setupCa -Force
Copy-Item -LiteralPath $releaseMsiManifestPath -Destination $setupMsiReleaseManifest -Force
Copy-Item -LiteralPath $recoveryWrapperSource -Destination $setupRecoveryWrapper
$setupConfigValues = @{
    schema_version = 'endpoint_windows_setup_config_v1'
    endpoint_origin = $EndpointOrigin.TrimEnd('/')
    installer_version = $Version
    installer_release_id = $releaseId
}
if ($SetupRevision) {
    $setupConfigValues['retained_setup_sha256'] = $RetainedSetupSha256
}
Write-Utf8NoBom $setupConfig ($setupConfigValues | ConvertTo-Json -Compress)

$previousMsi = $env:ENDPOINT_SETUP_MSI
$previousCoreArchive = $env:ENDPOINT_SETUP_CORE_ARCHIVE
$previousCa = $env:ENDPOINT_SETUP_CA_FILE
$previousConfig = $env:ENDPOINT_SETUP_CONFIG
$previousMsiReleaseManifest = $env:ENDPOINT_SETUP_MSI_RELEASE_MANIFEST
$previousRecoveryWrapper = $env:ENDPOINT_SETUP_RECOVERY_WRAPPER
$previousVersionFile = $env:ENDPOINT_SETUP_VERSION_FILE
try {
    $env:ENDPOINT_SETUP_MSI = $setupMsi
    $env:ENDPOINT_SETUP_CORE_ARCHIVE = $setupCoreArchive
    $env:ENDPOINT_SETUP_CA_FILE = $setupCa
    $env:ENDPOINT_SETUP_CONFIG = $setupConfig
    $env:ENDPOINT_SETUP_MSI_RELEASE_MANIFEST = $setupMsiReleaseManifest
    $env:ENDPOINT_SETUP_RECOVERY_WRAPPER = $setupRecoveryWrapper
    $env:ENDPOINT_SETUP_VERSION_FILE = $setupVersionFile
    & $python -m PyInstaller --noconfirm --clean --distpath $distRoot --workpath $workRoot (Join-Path $repositoryRoot 'pc_agent\pyinstaller_windows_setup.spec')
    if ($LASTEXITCODE -ne 0) { throw "Windows Setup PyInstaller build failed." }
}
finally {
    $env:ENDPOINT_SETUP_MSI = $previousMsi
    $env:ENDPOINT_SETUP_CORE_ARCHIVE = $previousCoreArchive
    $env:ENDPOINT_SETUP_CA_FILE = $previousCa
    $env:ENDPOINT_SETUP_CONFIG = $previousConfig
    $env:ENDPOINT_SETUP_MSI_RELEASE_MANIFEST = $previousMsiReleaseManifest
    $env:ENDPOINT_SETUP_RECOVERY_WRAPPER = $previousRecoveryWrapper
    $env:ENDPOINT_SETUP_VERSION_FILE = $previousVersionFile
}
$setupExe = Join-Path $distRoot 'EndpointAgentSetup.exe'
if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf)) { throw "Windows Setup executable is missing." }
& $python (Join-Path $repositoryRoot 'tools\canary\privileged_bootstrap_contract.py') $setupExe --output (Join-Path $releaseRoot 'setup-bootstrap-inspection.json')
if ($LASTEXITCODE -ne 0) { throw "Windows Setup bootstrap inspection failed." }
$releaseSetup = Join-Path $releaseRoot "EndpointAgentSetup-$releaseId-x64.exe"
Copy-Item -LiteralPath $setupExe -Destination $releaseSetup -Force
Assert-SecretFreeSetupArtifact -Path $releaseSetup
Set-SetupAuthenticodeSignature -Path $releaseSetup -Thumbprint $CodeSigningCertificateThumbprint -Timestamp $TimestampServer
$signature = Get-AuthenticodeSignature -FilePath $releaseSetup
$authenticodeStatus = switch ($signature.Status.ToString()) {
    'Valid' { 'valid' }
    'NotSigned' { 'unsigned' }
    default { 'invalid' }
}
$authenticodePublisher = if ($signature.SignerCertificate) {
    $signature.SignerCertificate.Subject
} else {
    $null
}
$msiSignature = Get-AuthenticodeSignature -FilePath $releaseMsi
$msiAuthenticodeStatus = switch ($msiSignature.Status.ToString()) {
    'Valid' { 'valid' }
    'NotSigned' { 'unsigned' }
    default { 'invalid' }
}
$msiAuthenticodePublisher = if ($msiSignature.SignerCertificate) {
    $msiSignature.SignerCertificate.Subject
} else {
    $null
}
$setupSha256 = (Get-FileHash -LiteralPath $releaseSetup -Algorithm SHA256).Hash.ToLowerInvariant()
$msiSha256 = (Get-FileHash -LiteralPath $releaseMsi -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Utf8NoBom (Join-Path $releaseRoot "EndpointAgentSetup-$releaseId-x64.release.json") (@{
    schema_version = 'endpoint_windows_setup_release_v1'
    version = $releaseId
    agent_version = $Version
    source_commit = $sourceCommit
    msi_source_commit = $msiSourceCommit
    filename = [IO.Path]::GetFileName($releaseSetup)
    setup_sha256 = $setupSha256
    msi_sha256 = $msiSha256
    authenticode_status = $authenticodeStatus
    authenticode_publisher = $authenticodePublisher
    msi_authenticode_status = $msiAuthenticodeStatus
    msi_authenticode_publisher = $msiAuthenticodePublisher
} | ConvertTo-Json -Compress)
Write-Host "Setup: $releaseSetup"
