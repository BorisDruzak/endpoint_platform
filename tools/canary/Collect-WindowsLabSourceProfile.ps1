# Fixed lab observation. Emit only the public source facts to stdout.
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($args.Count) { throw 'lab_source_arguments_forbidden' }

$releases = @{
    '3.2.205' = @{
        msi = '689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f'
        product = '{BB088838-672A-4C0C-860F-F0A683F3215C}'
        revision = 'f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649'
        core = '692d0d4b8b03a1d9c56c7063c2c878743dc08481a95e20478b163475bcec1227'
        service = '66be3a0293c688a4bab86e993f82bdf818b6482907287b822adeccedb879e26d'
        updater = '50823fb4bf96cf3bbec0c3ee4d110b4e603a7b957f5e73ac9d7bb6e777bf3ce9'
        launcher = 'abcf0c5d2b6f463365ab1c7b80f8c987c597b61b9124bb297bb55fdb435479b4'
        observer = '1.0.11'
        observer_sha256 = '16ce7040656edbc8e3e62df5af96c4e5b46e92b83e69cd3f32d22e4eb8186ce0'
    }
    '3.2.277' = @{
        msi = '1a611f6b6435d5cc644490af59ba6fcc8e70342bb1a0000651da75c5ee7c3f82'
        product = '{16571AA2-8CEE-4DEA-B5F6-E137E862B17E}'
        revision = 'ca68540ebf91a41cdb510e0727eaeef7e3b1e02b'
        core = '04daaddf83dc00055491fa58ff2f474c718fe6649924df0e5bdb7ea8a216ca34'
        service = 'ba93f93205bf1ef60b0f328ac1ef09f606f282ba844d4305aa8b7d79fe5824d8'
        updater = 'a912c824852f3fd8e710d81a31cac9138563ed00349a582cadddd0dab7bdfaf8'
        launcher = '8295126e32ab115a97626e3a3726704f8ba22900a03ad206a224e3d7a6df6d70'
        observer = '1.0.13'
        observer_sha256 = 'b504a8fb96ead642262494b53327c0c5a01da49a0285d9190c0364da72e399aa'
    }
}
$program = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Endpoint Platform'
$agent = Join-Path $program 'Agent'
$state = Join-Path $program 'installer-state'
$data = [Environment]::GetFolderPath('CommonApplicationData')
$agentData = Join-Path $data 'Endpoint Platform\Agent'

function Assert-SourceAcl($Item, [switch]$Leaf) {
    $acl = Get-Acl -LiteralPath $Item.FullName
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    # Enclosing directories may be owned by Windows TrustedInstaller.
    if (!$Leaf) {
        $trusted += 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    }
    if (!$descriptor.Owner -or $descriptor.Owner.Value -notin $trusted -or $null -eq $descriptor.DiscretionaryAcl) {
        throw 'lab_source_untrusted_acl'
    }
    # Match installer_fence namespace protection for replacement and ACL changes.
    # Evidence files also disallow content, attribute, and extended-attribute writes.
    $unsafeRights = if ($Leaf) { 0x500D0156 } else { 0x500D0040 }
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed) {
            throw 'lab_source_untrusted_acl'
        }
        if ($ace.AceFlags.HasFlag([Security.AccessControl.AceFlags]::InheritOnly)) {
            continue
        }
        if ($ace.SecurityIdentifier.Value -notin $trusted -and ($ace.AccessMask -band $unsafeRights)) {
            throw 'lab_source_untrusted_acl'
        }
    }
}

function Assert-LocalFile($Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item -isnot [IO.FileInfo]) { throw 'lab_source_regular_file_required' }
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'lab_source_reparse_path'
        }
        Assert-SourceAcl $item -Leaf:($item -is [IO.FileInfo])
        if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
    }
}

function Read-Fact($Path, [int]$Maximum = 16384) {
    Assert-LocalFile $Path
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -eq 0 -or $stream.Length -gt $Maximum) { throw 'lab_source_fact_size' }
        $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true))
        $reader.ReadToEnd() | ConvertFrom-Json
    } finally { $stream.Dispose() }
}

function Assert-Hash($Path, $Hash) {
    Assert-LocalFile $Path
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Hash) {
        throw 'lab_source_frozen_bytes_mismatch'
    }
}

function Assert-IdleNativeState {
    foreach ($leaf in @('transaction.json', 'upgrade.json', 'staged-trial-request.json')) {
        if (Test-Path -LiteralPath (Join-Path $state $leaf)) { throw 'lab_source_native_state_active' }
    }
    foreach ($leaf in @('staged-update.json', 'staged-update-recovery.json')) {
        $path = Join-Path $state $leaf
        if ((Test-Path -LiteralPath $path) -and (Read-Fact $path 65536).phase -cnotin @('accepted','rolled-back')) {
            throw 'lab_source_native_state_active'
        }
    }
    foreach ($leaf in @('pending_update.json', 'startup-attempt.json', 'terminal-outcome.json')) {
        if (Test-Path -LiteralPath (Join-Path $agentData "updates\$leaf")) { throw 'lab_source_core_update_active' }
    }
    foreach ($leaf in @('current-restore.json', 'selector-transition.json')) {
        if (Test-Path -LiteralPath (Join-Path $agent $leaf)) { throw 'lab_source_core_update_active' }
    }
    if (Get-Process -Name msiexec -ErrorAction SilentlyContinue) {
        throw 'lab_source_installer_running'
    }
}

function Read-LiveCore($Expected) {
    $hostPath = Join-Path $agent 'endpoint-agent-service.exe'
    $updatePath = Join-Path $agent 'endpoint-agent-updater.exe'
    Assert-Hash $hostPath $Expected.service
    Assert-Hash $updatePath $Expected.updater
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='EndpointAgent'"
    $updater = Get-CimInstance -ClassName Win32_Service -Filter "Name='EndpointAgentUpdater'"
    if ($svc.State -cne 'Running' -or $svc.StartMode -cne 'Auto' -or $svc.ProcessId -le 0 -or
        $svc.PathName -ine ('"{0}" --agent-service' -f $hostPath) -or
        $svc.StartName -ine 'NT AUTHORITY\LocalService' -or $updater.StartName -ine 'LocalSystem' -or
        $updater.PathName -ine ('"{0}" --updater-service' -f $updatePath) -or
        $updater.State -cne 'Stopped' -or $updater.StartMode -cne 'Manual') {
        throw 'lab_source_service_identity'
    }
    $hostImage = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($svc.ProcessId)"
    $coreImage = Join-Path $agent ("versions\{0}\pc_agent.exe" -f $Expected.version)
    $children = @(Get-CimInstance -ClassName Win32_Process -Filter "ParentProcessId=$($svc.ProcessId)" |
        Where-Object ExecutablePath -IEQ $coreImage)
    if ($hostImage.ExecutablePath -ine $hostPath -or $children.Count -ne 1) {
        throw 'lab_source_running_image'
    }
    Assert-Hash $coreImage $Expected.core
    @($svc.ProcessId, $children[0].ProcessId) -join ':'
}

function Read-NativeAck($Expected) {
    $j = Read-Fact (Join-Path $state 'installation-events\journal.json') 4194304
    if (!$j.facts -or $j.facts.Count -gt 4096) { throw 'lab_source_native_journal' }
    $last = @($j.facts)[-1]
    $event = $last.event
    $ack = $last.ack
    if ($last.delivery -cne 'delivered' -or $event.action -cne 'installed' -or $ack.state -cne 'installed' -or
        $event.native.exit_code -ne 0 -or $event.native.version -cne $Expected.version -or
        $event.native.product_code -ine $Expected.product -or $event.native.msi_sha256 -cne $Expected.msi -or
        $event.native.source_revision -cne $Expected.revision -or $event.sequence -lt 1 -or
        $ack.sequence -ne $event.sequence -or !$ack.received_at) {
        throw 'lab_source_native_ack'
    }
    foreach ($key in @('device_id', 'generation_id', 'event_id')) {
        $id = [guid]::Empty
        if ($ack.$key -cne $event.$key -or ![guid]::TryParseExact($event.$key, 'D', [ref]$id) -or
            $id -eq [guid]::Empty) { throw 'lab_source_native_ack_binding' }
    }
    $event | Select-Object device_id, generation_id, event_id, sequence
}

function Assert-OfflineFileTrust($Path) {
    # WinVerifyTrust cache-only prevents AIA, CRL or timestamp URL retrieval.
    # The immutable MSI hash independently pins the exact signed publisher bytes.
    if (!('EndpointLabSourceTrust' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class EndpointLabSourceTrust {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    private struct FileInfo {
        public uint Size;
        public string Path;
        public IntPtr Handle, Subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData {
        public uint Size;
        public IntPtr Policy, Sip;
        public uint UI, Revocation, Choice;
        public IntPtr File;
        public uint Action;
        public IntPtr State, URL;
        public uint Flags, Context;
        public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll", ExactSpelling=true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid policy, ref TrustData data);

    public static bool Verify(string path) {
        var file = new FileInfo { Size=(uint)Marshal.SizeOf(typeof(FileInfo)), Path=path };
        var data = new TrustData {
            Size=(uint)Marshal.SizeOf(typeof(TrustData)), UI=2, Choice=1, Action=1, Flags=0x1000
        };
        var policy = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
        data.File = Marshal.AllocHGlobal((int)file.Size);
        try {
            Marshal.StructureToPtr(file, data.File, false);
            return WinVerifyTrust(new IntPtr(-1), ref policy, ref data) == 0 && data.State != IntPtr.Zero;
        } finally {
            if (data.State != IntPtr.Zero) {
                data.Action = 2;
                WinVerifyTrust(new IntPtr(-1), ref policy, ref data);
            }
            Marshal.DestroyStructure(data.File, typeof(FileInfo));
            Marshal.FreeHGlobal(data.File);
        }
    }
}
"@
    }
    if (![EndpointLabSourceTrust]::Verify($Path)) { throw 'lab_source_offline_file_trust' }
}

try {
    if (![Environment]::Is64BitProcess) { throw 'lab_source_native_process_required' }
    $selectorPath = Join-Path $agent 'current.json'
    if (!(Test-Path -LiteralPath $selectorPath -PathType Leaf)) { throw 'lab_source_product_missing' }
    $selector = Read-Fact $selectorPath
    if ($selector.version -cnotmatch '^3\.2\.(205|277)$') { throw 'lab_source_unsupported_version' }
    $release = $releases[[string]$selector.version]
    $release.version = $selector.version
    if ($selector.schema_version -ne 1 -or $selector.source_revision -cne $release.revision) {
        throw 'lab_source_selector_mismatch'
    }

    Assert-IdleNativeState
    $installer = New-Object -ComObject WindowsInstaller.Installer
    if ($installer.ProductState($release.product) -ne 5 -or
        $installer.ProductInfo($release.product, 'VersionString') -cne $release.version -or
        $installer.FeatureState($release.product, 'EndpointAgentFeature') -ne 3 -or
        $installer.FeatureState($release.product, 'EndpointAgentInitialRuntimeFeature') -ne 3) {
        throw 'lab_source_installed_product'
    }
    foreach ($other in $releases.Values) {
        if ($other.product -ne $release.product -and $installer.ProductState($other.product) -ne -1) {
            throw 'lab_source_conflicting_product'
        }
    }
    $foundationPath = Join-Path $state 'foundation.json'
    if (Test-Path -LiteralPath $foundationPath) {
        $authority = Read-Fact $foundationPath
        if ($authority.schema_version -ne 1) { throw 'lab_source_foundation_record' }
        $foundation = $authority.release
        $media = Join-Path $state ("packages\{0}\EndpointAgent.msi" -f $release.msi)
    } else {
        $foundation = Read-Fact (Join-Path $agentData 'installer-cache\installer-provenance.json')
        if ($foundation.schema_version -cne 'endpoint_windows_installer_provenance_v1') {
            throw 'lab_source_foundation_record'
        }
        $media = Join-Path $agentData ("installer-cache\msi-{0}\EndpointAgent.msi" -f $release.msi)
    }
    if ($foundation.version -cne $release.version -or $foundation.source_revision -cne $release.revision -or
        $foundation.product_code -ine $release.product -or $foundation.package_sha256 -cne $release.msi) {
        throw 'lab_source_foundation_record'
    }
    Assert-Hash $media $release.msi
    Assert-OfflineFileTrust $media
    Assert-Hash $media $release.msi
    Assert-Hash (Join-Path $agent 'launcher.exe') $release.launcher

    $runtime = Read-LiveCore $release
    $ack = Read-NativeAck $release
    $os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID,CurrentBuildNumber,UBR
    $cpu = @(Get-CimInstance -ClassName Win32_Processor)
    $dmi = [guid](Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID
    if (!$cpu -or @($cpu | Where-Object Architecture -NE 9).Count -or $dmi -eq [guid]::Empty -or
        $dmi -eq [guid]'ffffffff-ffff-ffff-ffff-ffffffffffff' -or
        $os.EditionID -cnotmatch '^[A-Za-z0-9]{2,48}$' -or $os.CurrentBuildNumber -notmatch '^\d{4,6}$' -or $os.UBR -lt 0) {
        throw 'lab_source_windows_profile'
    }

    $client = Read-Fact (Join-Path $data 'EndpointPlatformSetupUpdates\client.json')
    $task = Get-ScheduledTask -TaskName 'EndpointSetupUpdater' -TaskPath '\'
    $observerPath = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ("EndpointPlatformSetupUpdater\{0}\EndpointSetupUpdater.ps1" -f $release.observer)
    $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    if ($client.client_version -cne $release.observer -or $client.script_sha256 -ine $release.observer_sha256 -or
        @($task.Actions).Count -ne 1 -or $task.State -notin @('Ready','Running') -or
        $task.Actions[0].Execute -ine $powershell -or $task.Principal.UserId -notin @('SYSTEM','S-1-5-18','NT AUTHORITY\SYSTEM') -or
        $task.Actions[0].Arguments -ine ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy AllSigned -File "{0}" -Mode Run' -f $observerPath)) {
        throw 'lab_source_observer_task'
    }
    Assert-Hash $observerPath $release.observer_sha256
    Assert-OfflineFileTrust $observerPath

    Assert-IdleNativeState
    if ((Read-LiveCore $release) -cne $runtime -or
        (Read-Fact $selectorPath).version -cne $release.version -or
        ((Read-NativeAck $release) | ConvertTo-Json -Compress) -cne ($ack | ConvertTo-Json -Compress)) {
        throw 'lab_source_changed_during_collection'
    }
    [ordered]@{
        schema_version = 'windows_setup_lab_source_v1'
        collected_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        foundation_version = $release.version
        core_version = $release.version
        observer_version = $release.observer
        foundation_msi_sha256 = $release.msi
        windows_edition = $os.EditionID
        windows_build = "$($os.CurrentBuildNumber).$($os.UBR)"
        architecture = 'amd64'
        dmi_uuid = $dmi.ToString('D')
        device_id = $ack.device_id
        generation_id = $ack.generation_id
        event_id = $ack.event_id
        sequence = $ack.sequence
    } | ConvertTo-Json -Compress
} catch {
    if ($_.Exception.Message -like 'lab_source_*') { throw $_.Exception.Message }
    throw 'lab_source_observation_failed'
}
