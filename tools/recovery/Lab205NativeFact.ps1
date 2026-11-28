# Included statically by the signed Lab Observer entry, after its local
# assignment, device, origin and terminal recovery authority checks.

function Get-Lab205Uuid5([guid]$Namespace,[string]$Name) {
    $hex = $Namespace.ToString('N')
    $namespaceBytes = [byte[]]::new(16)
    for ($i = 0; $i -lt $namespaceBytes.Length; $i++) {
        $namespaceBytes[$i] = [Convert]::ToByte($hex.Substring($i * 2,2),16)
    }
    $data = [byte[]]($namespaceBytes + [Text.Encoding]::UTF8.GetBytes($Name))
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $digest = $sha.ComputeHash($data) }
    finally { $sha.Dispose() }
    $digest[6] = ($digest[6] -band 15) -bor 80
    $digest[8] = ($digest[8] -band 63) -bor 128
    return [guid]::ParseExact([BitConverter]::ToString($digest,0,16).Replace('-',''),'N').ToString()
}

function Assert-Lab205FactShape($Object,[string[]]$Fields) {
    if ($null -eq $Object -or $Object -isnot [pscustomobject] -or
        (($Object.PSObject.Properties.Name | Sort-Object -CaseSensitive) -join '|') -cne
        (($Fields | Sort-Object -CaseSensitive) -join '|')) {
        throw 'LAB205_FACT_CONFLICT'
    }
}

function Get-Lab205FactTimestamp($Value) {
    $parsed = [DateTimeOffset]::MinValue
    if ($Value -isnot [string] -or $Value -cnotmatch '(?:Z|[+-][0-9]{2}:[0-9]{2})$' -or
        ![DateTimeOffset]::TryParse($Value,[Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None,[ref]$parsed)) {
        throw 'LAB205_FACT_CONFLICT'
    }
    return $parsed.UtcTicks
}

function Assert-Lab205FactSecurity([string]$Path,[switch]$Namespace) {
    $administrators = @('S-1-5-18','S-1-5-32-544')
    $trusted = if ($Namespace) {
        $administrators + 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    } else {
        $administrators
    }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
    if ($descriptor.Owner.Value -cnotin $trusted -or $null -eq $descriptor.DiscretionaryAcl -or
        (!$Namespace -and !$acl.AreAccessRulesProtected)) {
        throw 'LAB205_FACT_UNPROTECTED'
    }
    $seen = @{}
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.AceType -ne 'AccessAllowed') {
            throw 'LAB205_FACT_UNPROTECTED'
        }
        $sid = $ace.SecurityIdentifier.Value
        $seen[$sid] = $true
        if ($sid -cin $trusted) { continue }
        # Match the .205 native containing-directory delete and ACL authority gate.
        if (!$Namespace -or (([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -eq 0 -and
            ($ace.AccessMask -band 0x500D0040))) {
            throw 'LAB205_FACT_UNPROTECTED'
        }
    }
    if (!$Namespace -and (!$seen.ContainsKey($administrators[0]) -or !$seen.ContainsKey($administrators[1]))) {
        throw 'LAB205_FACT_UNPROTECTED'
    }
}

function Read-Lab205FactRecord([string]$Path) {
    Assert-NoReparse $Path
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'LAB205_FACT_UNAVAILABLE' }
    Assert-Lab205FactSecurity $Path
    return Read-AdministrativeRecord $Path
}

function Get-Lab205ExistingInstallationFact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$InstallerState,
        [Parameter(Mandatory)][string]$OperationId,
        [Parameter(Mandatory)][string]$DeviceId,
        [Parameter(Mandatory)]$Target
    )
    $uuid = '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    if ($OperationId -cnotmatch $uuid -or $DeviceId -cnotmatch $uuid -or
        $Target.version -cne '3.2.205' -or
        $Target.product_code -cne '{BB088838-672A-4C0C-860F-F0A683F3215C}' -or
        $Target.source_revision -cne 'f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649' -or
        $Target.package_sha256 -cne '689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f') {
        throw 'LAB205_FACT_SCOPE_INVALID'
    }

    $directory = Join-Path $InstallerState 'installation-events'
    Assert-NoReparse $directory
    if (!(Test-Path -LiteralPath $directory -PathType Container)) { throw 'LAB205_FACT_UNAVAILABLE' }
    Assert-Lab205FactSecurity $directory
    for ($parent = [IO.Directory]::GetParent($directory); $null -ne $parent; $parent = $parent.Parent) {
        Assert-Lab205FactSecurity $parent.FullName -Namespace
    }
    $anchor = Read-Lab205FactRecord (Join-Path $directory 'anchor.json')
    $mirror = Read-Lab205FactRecord (Join-Path $InstallerState 'installation-events-anchor.json')
    $journal = Read-Lab205FactRecord (Join-Path $directory 'journal.json')
    foreach ($record in @($anchor,$mirror)) {
        Assert-Lab205FactShape $record @('schema_version','anchor_id')
        if ($record.schema_version -isnot [int] -or $record.schema_version -ne 1 -or
            $record.anchor_id -cnotmatch $uuid -or $record.anchor_id -cne $anchor.anchor_id) {
            throw 'LAB205_FACT_CONFLICT'
        }
    }
    Assert-Lab205FactShape $journal @('schema_version','facts')
    if ($journal.schema_version -isnot [int] -or $journal.schema_version -ne 1 -or
        $journal.facts -isnot [array] -or $journal.facts.Count -gt 4096) {
        throw 'LAB205_FACT_CONFLICT'
    }

    $generation = Get-Lab205Uuid5 ([guid]$anchor.anchor_id) $DeviceId
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $nativeFields = @('version','product_code','source_revision','msi_sha256','exit_code')
    $bindingFields = @('device_id','event_id','generation_id','sequence')
    $previousEvent = $null
    $sequence = 0
    $targetFact = $null
    foreach ($fact in $journal.facts) {
        Assert-Lab205FactShape $fact @('transaction_id','action','occurred_at','native','cleanup','device_id','event','ack','delivery')
        if ($fact.transaction_id -cnotmatch $uuid -or !$seen.Add($fact.transaction_id) -or
            $fact.action -cnotin @('installed','removed') -or $fact.device_id -cne $DeviceId -or $null -ne $targetFact) {
            throw 'LAB205_FACT_CONFLICT'
        }

        $event = $fact.event
        $sequence++
        $eventId = Get-Lab205Uuid5 '847e53a8-25cd-47b4-832c-34b203231aed' ($fact.transaction_id + ':' + $fact.action)
        Assert-Lab205FactShape $event ($bindingFields + @('schema_version','previous_event_id','action','occurred_at','native','cleanup'))
        if ($event.schema_version -cne 'endpoint_installation_event_v1' -or
            $event.device_id -cne $DeviceId -or $event.event_id -cne $eventId -or
            $event.generation_id -cne $generation -or $event.sequence -isnot [int] -or $event.sequence -ne $sequence -or
            $event.previous_event_id -cne $previousEvent -or $event.action -cne $fact.action -or
            (Get-Lab205FactTimestamp $event.occurred_at) -ne (Get-Lab205FactTimestamp $fact.occurred_at)) {
            throw 'LAB205_FACT_CONFLICT'
        }
        $previousEvent = $eventId

        Assert-Lab205FactShape $fact.native $nativeFields
        Assert-Lab205FactShape $event.native $nativeFields
        foreach ($name in $nativeFields) {
            if ($event.native.$name -cne $fact.native.$name) { throw 'LAB205_FACT_CONFLICT' }
        }
        if ($fact.native.exit_code -isnot [int] -or $event.native.exit_code -isnot [int] -or $fact.native.exit_code -ne 0 -or
            $fact.native.version -cnotmatch '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$' -or
            $fact.native.product_code -cnotmatch '^\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\}$' -or
            $fact.native.source_revision -cnotmatch '^[0-9a-f]{40}$' -or $fact.native.msi_sha256 -cnotmatch '^[0-9a-f]{64}$') {
            throw 'LAB205_FACT_CONFLICT'
        }
        Assert-Lab205FactShape $fact.cleanup @('support','browser')
        Assert-Lab205FactShape $event.cleanup @('support','browser')
        if ($fact.cleanup.support -cnotin @('complete','incomplete','not_applicable') -or
            $fact.cleanup.browser -cnotin @('complete','external_preserved','conflict','failed','not_applicable') -or
            $event.cleanup.support -cne $fact.cleanup.support -or $event.cleanup.browser -cne $fact.cleanup.browser) {
            throw 'LAB205_FACT_CONFLICT'
        }

        if ($null -eq $fact.ack) {
            if ($fact.delivery -cne 'pending' -or $fact.transaction_id -cne $OperationId) {
                throw 'LAB205_FACT_CONFLICT'
            }
        } else {
            Assert-Lab205FactShape $fact.ack ($bindingFields + @('schema_version','state','received_at'))
            foreach ($name in $bindingFields) {
                if ($fact.ack.$name -cne $event.$name) { throw 'LAB205_FACT_CONFLICT' }
            }
            if ($fact.ack.schema_version -cne 'endpoint_installation_event_ack_v1' -or
                $fact.ack.sequence -isnot [int] -or $fact.ack.state -cne $fact.action -or $fact.delivery -cne 'delivered') {
                throw 'LAB205_FACT_CONFLICT'
            }
            $null = Get-Lab205FactTimestamp $fact.ack.received_at
        }
        if ($sequence -eq 1) {
            if ($fact.transaction_id -ceq $OperationId -or $fact.action -cne 'installed' -or $null -eq $fact.ack -or
                $fact.native.version -cne '3.2.192' -or
                $fact.native.product_code -cne '{ED424664-ADA7-496F-8E49-D43E053091AB}' -or
                $fact.native.source_revision -cne '050b541ff0783678ef34df804455ba7f602660a6' -or
                $fact.native.msi_sha256 -cne '32d3888e7ee1ddbe15dc262200ac4365ea3279cbd52bab02077d0dde5e6ae1ff') {
                throw 'LAB205_FACT_CONFLICT'
            }
        } elseif ($sequence -eq 2 -and $fact.transaction_id -ceq $OperationId) {
            $targetFact = $fact
        } else {
            throw 'LAB205_FACT_CONFLICT'
        }
    }

    if ($null -eq $targetFact) { throw 'LAB205_FACT_UNAVAILABLE' }
    if ($targetFact.action -cne 'installed' -or
        $targetFact.native.version -cne $Target.version -or $targetFact.native.product_code -cne $Target.product_code -or
        $targetFact.native.source_revision -cne $Target.source_revision -or $targetFact.native.msi_sha256 -cne $Target.package_sha256) {
        throw 'LAB205_FACT_CONFLICT'
    }
    $status = if ($null -eq $targetFact.ack) { 'pending' } else { 'acknowledged' }
    return [pscustomobject]@{
        status = $status
        event_id = $targetFact.event.event_id
        generation_id = $targetFact.event.generation_id
        sequence = $targetFact.event.sequence
    }
}
