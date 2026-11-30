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
        msi_tree = 'c0d0ecbf1052d034cc61595a05dda4f0b0ed8ecc61e140874d68c43f2fdd43c8'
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
    if ($item -isnot [IO.FileInfo] -or $item.LinkType) { throw 'lab_source_regular_file_required' }
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'lab_source_reparse_path'
        }
        Assert-SourceAcl $item -Leaf:($item -is [IO.FileInfo])
        if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
    }
}

function Read-Fact($Path, [int]$Maximum = 16384, [switch]$WithDigest) {
    Assert-LocalFile $Path
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -eq 0 -or $stream.Length -gt $Maximum) { throw 'lab_source_fact_size' }
        if ($WithDigest) {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
            finally { $sha.Dispose() }
            $stream.Position = 0
        }
        $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true))
        $value = $reader.ReadToEnd() | ConvertFrom-Json
        if ($WithDigest) { @{value=$value; digest=$hash} } else { $value }
    } finally { $stream.Dispose() }
}

function Assert-Hash($Path, $Hash) {
    Assert-LocalFile $Path
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Hash) {
        throw 'lab_source_frozen_bytes_mismatch'
    }
}

function Assert-FactFields($Value, [string[]]$Fields) {
    if ($Value -isnot [pscustomobject] -or
        (Compare-Object -ReferenceObject $Fields -DifferenceObject @($Value.PSObject.Properties.Name) -CaseSensitive)) {
        throw 'lab_source_native_state_active'
    }
}

function Test-NativeUuid($Value) {
    $Value -is [string] -and $Value -cmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -and
        $Value -cne [guid]::Empty.ToString('D')
}

function Test-NativeInteger($Value) {
    $Value -is [int] -or $Value -is [long]
}

function ConvertTo-CanonicalBinding($Value) {
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string] -and $Value -cmatch '^[A-Za-z0-9._{}-]+$') {
        return '"' + $Value + '"'
    }
    if ($Value -isnot [pscustomobject]) { throw 'lab_source_native_state_active' }
    [string[]]$names = $Value.PSObject.Properties.Name
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $parts = foreach ($name in $names) {
        if ($name -cnotmatch '^[a-z][a-z0-9_]*$') { throw 'lab_source_native_state_active' }
        '"' + $name + '":' + (ConvertTo-CanonicalBinding $Value.$name)
    }
    '{' + ($parts -join ',') + '}'
}

function Get-TextDigest([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Get-InventoryTreeDigest($Entries) {
    [string[]]$names = $Entries.Keys
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $text = [Text.StringBuilder]::new()
    foreach ($name in $names) {
        $item = $Entries[$name]
        $size = $item.size.ToString([Globalization.CultureInfo]::InvariantCulture)
        [void]$text.Append((@($name, $size, $item.sha256) -join [char]0)).Append([char]10)
    }
    Get-TextDigest $text.ToString()
}

function Assert-RetainedRuntimeTrees($Expected, $MsiTree, $CandidateTree) {
    $path = Join-Path $agent ("versions\{0}\endpoint-update-manifest.json" -f $Expected.version)
    $manifest = Read-Fact $path 4194304
    Assert-FactFields $manifest @('schema_version','version','source_revision','files')
    if (!(Test-NativeInteger $manifest.schema_version) -or $manifest.schema_version -ne 1 -or
        $manifest.version -cne $Expected.version -or $manifest.source_revision -cne $Expected.revision -or
        $manifest.files -isnot [array] -or $manifest.files.Count -lt 1 -or $manifest.files.Count -gt 10000) {
        throw 'lab_source_native_state_active'
    }
    $entries = @{}
    foreach ($item in $manifest.files) {
        Assert-FactFields $item @('path','size','sha256')
        if ($item.path -isnot [string] -or $item.path -cnotmatch '^[ -~]+$' -or $entries.ContainsKey($item.path) -or
            !(Test-NativeInteger $item.size) -or $item.size -lt 0 -or $item.sha256 -cnotmatch '^[0-9a-f]{64}$') {
            throw 'lab_source_native_state_active'
        }
        $entries[$item.path] = $item
    }
    if ('pc_agent.exe' -cnotin $entries.Keys -or $entries.ContainsKey('endpoint_agent_core.exe') -or
        ($null -ne $CandidateTree -and (Get-InventoryTreeDigest $entries) -cne $CandidateTree)) {
        throw 'lab_source_native_state_active'
    }
    # The MSI's signed original inventory uses the embedded executable name.
    $entries['endpoint_agent_core.exe'] = $entries['pc_agent.exe']
    $entries.Remove('pc_agent.exe')
    if ((Get-InventoryTreeDigest $entries) -cne $MsiTree) {
        throw 'lab_source_native_state_active'
    }
}

function Get-LifecycleEventId([string]$TransactionId, [string]$Action) {
    # UUIDv5 over the frozen installation-event namespace in network byte order.
    [byte[]]$namespace = 0x84,0x7e,0x53,0xa8,0x25,0xcd,0x47,0xb4,0x83,0x2c,0x34,0xb2,0x03,0x23,0x1a,0xed
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash($namespace + [Text.Encoding]::UTF8.GetBytes("${TransactionId}:$Action")) }
    finally { $sha.Dispose() }
    $hash[6] = ($hash[6] -band 0x0f) -bor 0x50
    $hash[8] = ($hash[8] -band 0x3f) -bor 0x80
    $hex = [BitConverter]::ToString($hash, 0, 16).Replace('-', '')
    ([guid]::ParseExact($hex, 'N')).ToString('D')
}

function Read-LifecycleTimestamp($Value) {
    $stamp = [DateTimeOffset]::MinValue
    if ($Value -isnot [string] -or $Value -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?(Z|[+-]\d{2}:\d{2})$' -or
        ![DateTimeOffset]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$stamp)) {
        throw 'lab_source_native_state_active'
    }
    $stamp
}

function Assert-DeliveredLifecycleFact($Fact, $Action, $Release) {
    $event = $Fact.event
    $ack = $Fact.ack
    Assert-FactFields $Fact @('transaction_id','action','occurred_at','native','cleanup','device_id','event','ack','delivery')
    Assert-FactFields $event @('schema_version','device_id','event_id','generation_id','sequence',
        'previous_event_id','action','occurred_at','native','cleanup')
    Assert-FactFields $ack @('schema_version','device_id','event_id','generation_id','sequence','state','received_at')
    $nativeFields = @('version','product_code','source_revision','msi_sha256','exit_code')
    $cleanupFields = @('support','browser')
    Assert-FactFields $Fact.native $nativeFields
    Assert-FactFields $event.native $nativeFields
    Assert-FactFields $Fact.cleanup $cleanupFields
    Assert-FactFields $event.cleanup $cleanupFields
    if (!(Test-NativeUuid $Fact.transaction_id) -or !(Test-NativeUuid $event.device_id) -or
        !(Test-NativeUuid $event.generation_id) -or !(Test-NativeUuid $event.previous_event_id) -or
        $Fact.delivery -cne 'delivered' -or $Fact.action -cne $Action -or $event.action -cne $Action -or $ack.state -cne $Action -or
        $event.schema_version -cne 'endpoint_installation_event_v1' -or $ack.schema_version -cne 'endpoint_installation_event_ack_v1' -or
        $event.event_id -cne (Get-LifecycleEventId $Fact.transaction_id $Action) -or $event.previous_event_id -ceq $event.event_id -or
        $Fact.device_id -cne $event.device_id -or $ack.device_id -cne $event.device_id -or
        $ack.generation_id -cne $event.generation_id -or $ack.event_id -cne $event.event_id -or
        !(Test-NativeInteger $event.sequence) -or !(Test-NativeInteger $ack.sequence) -or
        $event.sequence -lt 2 -or $event.sequence -gt [int]::MaxValue -or $ack.sequence -ne $event.sequence -or
        !(Test-NativeInteger $event.native.exit_code) -or $event.native.exit_code -ne 0 -or
        $event.native.version -cne $Release.version -or $event.native.msi_sha256 -cne $Release.msi -or
        $event.native.product_code -cne $Release.product -or $event.native.source_revision -cne $Release.revision -or
        (Read-LifecycleTimestamp $Fact.occurred_at) -ne (Read-LifecycleTimestamp $event.occurred_at)) {
        throw 'lab_source_native_state_active'
    }
    $null = Read-LifecycleTimestamp $ack.received_at
    $cleanup = if ($Action -ceq 'removed') { 'complete' } else { 'not_applicable' }
    foreach ($field in $cleanupFields) {
        if ($Fact.cleanup.$field -cne $cleanup -or $event.cleanup.$field -cne $cleanup) {
            throw 'lab_source_native_state_active'
        }
    }
    foreach ($field in $nativeFields) {
        if ($null -eq $Fact.native.$field -or $Fact.native.$field.GetType() -ne $event.native.$field.GetType() -or
            $Fact.native.$field -cne $event.native.$field) {
            throw 'lab_source_native_state_active'
        }
    }
}

function Assert-StandaloneStock277($Expected, $Barrier, $ReadyDigest, $Successor, $StageOperation) {
    $lifecycle = Read-Fact (Join-Path $state 'standalone-lifecycle.json') 4096
    Assert-FactFields $lifecycle @('schema_version','transaction_id','operation','package',
        'previous_upgrade_id','previous_ready_sha256','receipt_sha256')
    $package = $lifecycle.package
    Assert-FactFields $package @('schema_version','version','source_revision','package_sha256',
        'product_code','initial_runtime_tree_sha256')
    if (!(Test-NativeInteger $lifecycle.schema_version) -or $lifecycle.schema_version -ne 1 -or
        !(Test-NativeUuid $lifecycle.transaction_id) -or $lifecycle.operation -cne 'install' -or
        $lifecycle.previous_upgrade_id -cne $Barrier.upgrade_id -or
        $lifecycle.previous_ready_sha256 -cne $ReadyDigest -or
        $package.schema_version -cne 'endpoint_windows_release_v1' -or $package.version -cne $Expected.version -or
        $package.package_sha256 -cne $Expected.msi -or $package.product_code -cne $Expected.product -or
        $package.source_revision -cne $Expected.revision -or
        $package.initial_runtime_tree_sha256 -cne $Expected.msi_tree) {
        throw 'lab_source_native_state_active'
    }
    $receipt = Read-Fact (Join-Path $state ("transactions\{0}\completed.json" -f $lifecycle.transaction_id)) 16384 -WithDigest
    $completed = $receipt.value
    Assert-FactFields $completed @('schema_version','transaction_id','phase','operation','package',
        'selected','previous','service_states','service_startup','startup_restored','sequence','helpers')
    Assert-FactFields $completed.package @('sha256','product_code','package_code','version','source_revision')
    $journal = Read-Fact (Join-Path $state 'installation-events\journal.json') 4194304
    Assert-FactFields $journal @('schema_version','facts')
    if ($receipt.digest -cne $lifecycle.receipt_sha256 -or !(Test-NativeInteger $completed.schema_version) -or
        $completed.schema_version -ne 1 -or $completed.transaction_id -cne $lifecycle.transaction_id -or
        $completed.operation -cne 'install' -or $completed.phase -cne 'complete' -or
        $completed.startup_restored -isnot [bool] -or !$completed.startup_restored -or
        $completed.package.sha256 -cne $Expected.msi -or $completed.package.version -cne $Expected.version -or
        $completed.package.product_code -cne $Expected.product -or $completed.package.source_revision -cne $Expected.revision -or
        !(Test-NativeInteger $journal.schema_version) -or $journal.schema_version -ne 1 -or
        $journal.facts -isnot [array] -or $journal.facts.Count -lt 3 -or $journal.facts.Count -gt 4096 -or
        @($journal.facts)[-1].transaction_id -cne $lifecycle.transaction_id) {
        throw 'lab_source_native_state_active'
    }
    $installed290, $removed290, $installed277 = @($journal.facts)[-3..-1]
    Assert-DeliveredLifecycleFact $installed290 'installed' $Successor
    Assert-DeliveredLifecycleFact $removed290 'removed' $Successor
    Assert-DeliveredLifecycleFact $installed277 'installed' $Expected
    if ($installed290.transaction_id -cne $Barrier.new_transaction_id -or
        $installed290.transaction_id -cne $StageOperation -or
        $removed290.transaction_id -ceq $installed290.transaction_id -or
        $removed290.transaction_id -ceq $installed277.transaction_id -or
        $installed277.transaction_id -ceq $installed290.transaction_id -or
        $removed290.event.previous_event_id -cne $installed290.event.event_id -or
        $installed277.event.previous_event_id -cne $removed290.event.event_id -or
        $removed290.event.sequence -ne ($installed290.event.sequence + 1) -or
        $installed277.event.sequence -ne ($removed290.event.sequence + 1)) {
        throw 'lab_source_native_state_active'
    }
    foreach ($fact in @($installed290, $removed290)) {
        if ($fact.device_id -cne $installed277.device_id -or $fact.event.generation_id -cne $installed277.event.generation_id) {
            throw 'lab_source_native_state_active'
        }
    }
    # The main collection separately verifies the current delivered ACK and live Core.
    # Recheck the installed MSI inventory against the protected package receipt.
    Assert-RetainedRuntimeTrees $Expected $package.initial_runtime_tree_sha256 $null
}

function Assert-CompletedStock277($Expected) {
    # Stock .277 leaves the compound barrier after completion. Only the
    # matching protected history and exact ready bytes establish completion.
    $fields = @('schema_version','upgrade_id','new_transaction_id','old_package_sha256','new_package_sha256')
    $barrier = Read-Fact (Join-Path $state 'upgrade.json') 4096
    Assert-FactFields $barrier $fields
    if (!(Test-NativeInteger $barrier.schema_version) -or $barrier.schema_version -ne 1 -or
        !(Test-NativeUuid $barrier.upgrade_id) -or !(Test-NativeUuid $barrier.new_transaction_id) -or
        $barrier.old_package_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $barrier.old_package_sha256 -ceq $Expected.msi) {
        throw 'lab_source_native_state_active'
    }
    $standalone = $barrier.new_package_sha256 -cne $Expected.msi
    $successorRelease = $Expected
    if ($standalone) {
        # Reviewed MSI and normalized Core inventories from the exact signed Lab media.
        if ($barrier.old_package_sha256 -cne 'f4c3184c53a3f09637e2b9cc056b95787e1029e01f5343783879c8c204a76a24' -or
            $barrier.new_package_sha256 -cne 'cc572d641f64b67b2aa320aa5eafca2bd2554c8b48a669809cf445ee72002400') {
            throw 'lab_source_native_state_active'
        }
        $successorRelease = @{version='3.2.290'; msi=$barrier.new_package_sha256;
            product='{4649A858-0D2E-4542-BA07-CA88E3D44FF6}'; revision='c212bcb703b4656848299fd62cecf7d4deb16269'}
    }
    $history = Join-Path $state ("upgrade-history\{0}" -f $barrier.upgrade_id)
    $historicalBarrier = Read-Fact (Join-Path $history 'barrier.json') 4096
    $readyFile = Read-Fact (Join-Path $history 'ready.json') 4096 -WithDigest
    $ready = $readyFile.value
    $complete = Read-Fact (Join-Path $history 'complete.json') 4096
    $successor = @('successor_product_code','source_revision')
    Assert-FactFields $historicalBarrier $fields
    Assert-FactFields $ready ($fields + $successor + 'phase')
    Assert-FactFields $complete ($fields + $successor + 'ready_sha256')
    foreach ($record in @($historicalBarrier, $ready, $complete)) {
        foreach ($field in $fields) {
            if ($record.$field.GetType() -ne $barrier.$field.GetType() -or $record.$field -cne $barrier.$field) {
                throw 'lab_source_native_state_active'
            }
        }
    }
    if ($ready.phase -cne 'ready' -or $complete.ready_sha256 -cne $readyFile.digest -or
        $ready.successor_product_code -cne $successorRelease.product -or $complete.successor_product_code -cne $successorRelease.product -or
        $ready.source_revision -cne $successorRelease.revision -or $complete.source_revision -cne $successorRelease.revision) {
        throw 'lab_source_native_state_active'
    }

    # A retained trial request must match both identical accepted records
    # and the same old and new releases as the committed compound upgrade.
    $primary = Read-Fact (Join-Path $state 'staged-update.json') 65536 -WithDigest
    $copy = Read-Fact (Join-Path $state 'staged-update-recovery.json') 65536 -WithDigest
    $stage = $primary.value
    $request = Read-Fact (Join-Path $state 'staged-trial-request.json') 8192
    Assert-FactFields $stage @('schema_version','binding','binding_sha256','phase','sequence','attempt_id','owner','switched_at','safe_code')
    Assert-FactFields $request @('operation_id','attempt_id','binding_sha256','created_ns')
    $binding = $stage.binding
    Assert-FactFields $binding @('operation_id','old_release','new_release','selected_before','previous_before',
        'selected_tree_sha256_before','previous_tree_sha256_before','candidate_version',
        'candidate_source_revision','candidate_tree_sha256')
    $releaseFields = @('schema_version','version','source_revision','package_sha256','product_code','initial_runtime_tree_sha256')
    foreach ($item in @($binding.old_release, $binding.new_release)) {
        Assert-FactFields $item $releaseFields
        if ($item.schema_version -cne 'endpoint_windows_release_v1') { throw 'lab_source_native_state_active' }
    }
    if ($primary.digest -cne $copy.digest -or $stage.schema_version -cne 'endpoint_windows_staged_update_v1' -or
        $stage.phase -cne 'accepted' -or !(Test-NativeInteger $stage.sequence) -or $stage.sequence -lt 5 -or $stage.sequence -gt 1024 -or
        $null -ne $stage.safe_code -or !$stage.switched_at -or !(Test-NativeUuid $stage.attempt_id) -or
        !(Test-NativeUuid $binding.operation_id) -or $request.operation_id -cne $binding.operation_id -or
        $request.attempt_id -cne $stage.attempt_id -or $request.created_ns -le 0 -or
        !(Test-NativeInteger $request.created_ns) -or
        $request.binding_sha256 -cne $stage.binding_sha256 -or
        $binding.old_release.package_sha256 -cne $barrier.old_package_sha256 -or
        $binding.new_release.package_sha256 -cne $successorRelease.msi -or $binding.new_release.product_code -cne $successorRelease.product -or
        $binding.new_release.version -cne $successorRelease.version -or $binding.candidate_version -cne $successorRelease.version -or
        $binding.new_release.source_revision -cne $successorRelease.revision -or $binding.candidate_source_revision -cne $successorRelease.revision) {
        throw 'lab_source_native_state_active'
    }
    if ($stage.binding_sha256 -cne (Get-TextDigest (ConvertTo-CanonicalBinding $binding))) {
        throw 'lab_source_native_state_active'
    }
    if ($standalone) {
        if ($binding.old_release.version -cne '3.2.287' -or
            $binding.old_release.product_code -cne '{F5C295CF-2C9D-4CD5-8C52-73DD84946FC2}' -or
            $binding.old_release.source_revision -cne '2dfb0be749b4e3fdc18b7749e1d1b3895963bc12' -or
            $binding.candidate_tree_sha256 -cne '60780e11de8e5900700013f0f6d445a7d6bb9019ce0daea26621cd8cbe9a4cef' -or
            $binding.new_release.initial_runtime_tree_sha256 -cne '98dd3389b9e89451f2a92a814fcb188ae3685a4596d8f6ee633e7c89f9a9d5c8') {
            throw 'lab_source_native_state_active'
        }
        Assert-StandaloneStock277 $Expected $barrier $readyFile.digest $successorRelease $binding.operation_id
    } else {
        Assert-RetainedRuntimeTrees $Expected $binding.new_release.initial_runtime_tree_sha256 $binding.candidate_tree_sha256
    }

    Assert-FactFields $stage.owner @('pid','created','hash','sid','elevated')
    $owner = $stage.owner
    if (!(Test-NativeInteger $owner.pid) -or $owner.pid -le 0 -or $owner.pid -gt [int]::MaxValue -or
        !(Test-NativeInteger $owner.created) -or $owner.created -le 0 -or
        $owner.hash -cnotmatch '^[0-9a-f]{64}$' -or $owner.sid -cnotmatch '^S-1-[0-9-]+$' -or
        $owner.elevated -isnot [bool] -or !$owner.elevated) {
        throw 'lab_source_native_state_active'
    }
    $process = Get-Process -Id $owner.pid -ErrorAction SilentlyContinue
    if ($process -and $process.StartTime.ToFileTimeUtc() -eq $owner.created) { throw 'lab_source_native_state_active' }
}

function Assert-IdleNativeState($Expected) {
    foreach ($leaf in @('transaction.json', 'native-continuation.json')) {
        if (Test-Path -LiteralPath (Join-Path $state $leaf)) { throw 'lab_source_native_state_active' }
    }
    $children = Join-Path $state 'children'
    if ((Test-Path -LiteralPath $children) -and
        (Get-ChildItem -LiteralPath $children -Directory -Force |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'transaction.json') } | Select-Object -First 1)) {
        throw 'lab_source_native_state_active'
    }
    $markers = @('upgrade.json', 'upgrade-history', 'staged-trial-request.json',
        'staged-update.json', 'staged-update-recovery.json', 'standalone-lifecycle.json')
    if ($markers | Where-Object { Test-Path -LiteralPath (Join-Path $state $_) } | Select-Object -First 1) {
        if ($Expected.version -cne '3.2.277') { throw 'lab_source_native_state_active' }
        try { Assert-CompletedStock277 $Expected } catch {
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

    Assert-IdleNativeState $release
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

    Assert-IdleNativeState $release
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
