# Definition-only same-run Security/5157 capture. The coordinator must first
# establish native containment and verify the original audit policy is restored.

function New-CngUdpTupleV1SecurityPlan {
    param($Window, [string]$ExpectedNonce)

    if ($ExpectedNonce -cnotmatch '\A[0-9a-f]{32}\z' -or $Window -isnot [pscustomobject]) {
        throw 'UDP_TUPLE_V1_SECURITY_WINDOW_BINDING'
    }
    $names = @('StartFileTime', 'EndFileTime', 'Source', 'RawStdoutSha256', 'Nonce')
    $properties = @($Window.PSObject.Properties)
    if ($properties.Count -ne $names.Count) { throw 'UDP_TUPLE_V1_SECURITY_WINDOW_BINDING' }
    foreach ($name in $names) {
        if (@($properties.Name) -cnotcontains $name -or $Window.$name -isnot [string]) {
            throw 'UDP_TUPLE_V1_SECURITY_WINDOW_BINDING'
        }
    }
    if ($Window.Nonce -cne $ExpectedNonce -or $Window.Source -cne 'UdpTupleV1BoundNativeActiveWindowFILETIME' -or
        $Window.RawStdoutSha256 -cnotmatch '\A[A-F0-9]{64}\z') {
        throw 'UDP_TUPLE_V1_SECURITY_WINDOW_BINDING'
    }

    $culture = [Globalization.CultureInfo]::InvariantCulture
    [long]$start = 0
    [long]$end = 0
    if ($Window.StartFileTime -cnotmatch '\A[1-9][0-9]{0,18}\z' -or $Window.EndFileTime -cnotmatch '\A[1-9][0-9]{0,18}\z' -or
        -not [long]::TryParse($Window.StartFileTime, [Globalization.NumberStyles]::None, $culture, [ref]$start) -or
        -not [long]::TryParse($Window.EndFileTime, [Globalization.NumberStyles]::None, $culture, [ref]$end) -or
        $end -le $start -or $end - $start -gt 600000000L) {
        throw 'UDP_TUPLE_V1_SECURITY_WINDOW_RANGE'
    }
    $format = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'"
    $startUtc = [DateTime]::FromFileTimeUtc($start).ToString($format, $culture)
    $endUtc = [DateTime]::FromFileTimeUtc($end).ToString($format, $culture)
    return [ordered]@{
        Start = $start
        End = $end
        Window = [ordered]@{
            StartFileTime = $Window.StartFileTime; EndFileTime = $Window.EndFileTime
            StartUtc = $startUtc; EndUtc = $endUtc; Source = $Window.Source
            RawStdoutSha256 = $Window.RawStdoutSha256; Nonce = $ExpectedNonce
            XPath = "*[System[(EventID=5157) and TimeCreated[@SystemTime >= '$startUtc' and @SystemTime <= '$endUtc']]]"
            Channel = 'Security'; PathType = 'LogName'; ReverseDirection = $false; TolerateQueryErrors = $false
        }
    }
}

function Get-CngUdpTupleV1SecurityHash {
    param([byte[]]$Bytes)

    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Assert-CngUdpTupleV1SecurityDirectory {
    param([string]$Path)

    $cursor = [IO.DirectoryInfo]::new($Path)
    while ($null -ne $cursor) {
        $attributes = [IO.File]::GetAttributes($cursor.FullName)
        if (-not ($attributes -band [IO.FileAttributes]::Directory) -or
            ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'UDP_TUPLE_V1_SECURITY_STAGE_DIRECTORY'
        }
        $cursor = $cursor.Parent
    }
}

function Read-CngUdpTupleV1SecurityPinnedSource {
    param([IO.FileStream]$Stream, [string]$ExpectedHash)

    if ($Stream.Length -lt 1 -or $Stream.Length -gt 131072) { throw 'UDP_TUPLE_V1_SECURITY_SOURCE_BOUND' }
    $Stream.Position = 0
    $bytes = [byte[]]::new([int]$Stream.Length)
    $offset = 0
    while ($offset -lt $bytes.Length) {
        $read = $Stream.Read($bytes, $offset, $bytes.Length - $offset)
        if ($read -le 0) { throw 'UDP_TUPLE_V1_SECURITY_SOURCE_SHORT' }
        $offset += $read
    }
    if ($Stream.ReadByte() -ne -1 -or (Get-CngUdpTupleV1SecurityHash $bytes) -cne $ExpectedHash) {
        throw 'UDP_TUPLE_V1_SECURITY_SOURCE_HASH'
    }
    return ,$bytes
}

function Open-CngUdpTupleV1SecurityPinnedSource {
    param([string]$Path, [string]$ExpectedHash)

    if (([IO.File]::GetAttributes($Path) -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint))) {
        throw 'UDP_TUPLE_V1_SECURITY_SOURCE_FILE'
    }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $bytes = Read-CngUdpTupleV1SecurityPinnedSource $stream $ExpectedHash
        return @{ Stream = $stream; Bytes = $bytes }
    } catch {
        $stream.Dispose()
        throw
    }
}

function New-CngUdpTupleV1SecurityModule {
    param([byte[]]$CoreBytes, $Plan)

    $coreHash = '8589DC80DA007F625C46B5EAD9FFB8F5C85601A80FBA7777191D86B51EA2AD9E'
    if ((Get-CngUdpTupleV1SecurityHash $CoreBytes) -cne $coreHash) { throw 'UDP_TUPLE_V1_SECURITY_CORE_HASH' }
    $tokens = $null
    $errors = $null
    $source = [Text.UTF8Encoding]::new($false, $true).GetString($CoreBytes)
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
    if (@($errors).Count) { throw 'UDP_TUPLE_V1_SECURITY_CORE_PARSE' }

    $allowed = @('Get-CngS5157V2Hash', 'Get-CngS5157V2Utf8', 'Limit-CngS5157V2Text',
        'Get-CngS5157V2Error', 'ConvertTo-CngS5157V2Time', 'Assert-CngS5157V2Unsigned', 'Test-CngS5157V2Xml',
        'New-CngS5157V2Capture', 'Update-CngS5157V2Clock', 'Invoke-CngS5157V2Phase', 'Invoke-CngS5157V2Core',
        'Assert-CngS5157V2NoReparse', 'Save-CngS5157V2Bytes', 'Get-CngS5157V2GuestFacts',
        'Assert-CngS5157V2GuestFacts', 'New-CngS5157V2Envelope')
    $definitions = [Collections.Generic.List[string]]::new()
    foreach ($name in $allowed) {
        $nodes = @($ast.EndBlock.Statements | Where-Object {
            $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
        })
        $prefix = 'function ' + $name
        if ($nodes.Count -ne 1 -or -not $nodes[0].Extent.Text.StartsWith($prefix, [StringComparison]::Ordinal)) {
            throw 'UDP_TUPLE_V1_SECURITY_CORE_FUNCTION_SET'
        }
        $definition = 'function script:' + $nodes[0].Extent.Text.Substring('function '.Length)
        if ($name -ceq 'Test-CngS5157V2Xml') {
            # Only this exact, hash-pinned historical guard is rebound. Keep
            # all parsing, error handling and save-before-parse ordering.
            $historical = "if(`$ft -lt 134383241287479678L -or `$ft -gt 134383241289915855L){throw 'XML_OUTSIDE_WINDOW'}"
            $bound = "if(`$ft -lt `$script:CngUdpTupleV1ReadPlan.Start -or `$ft -gt `$script:CngUdpTupleV1ReadPlan.End){throw 'XML_OUTSIDE_WINDOW'}"
            $first = $definition.IndexOf($historical, [StringComparison]::Ordinal)
            if ($first -lt 0 -or $definition.LastIndexOf($historical, [StringComparison]::Ordinal) -ne $first) {
                throw 'UDP_TUPLE_V1_SECURITY_CORE_XML_GUARD'
            }
            $definition = $definition.Replace($historical, $bound)
        }
        $definitions.Add($definition)
    }
    $initial = @{ Plan = $Plan; Definitions = $definitions.ToArray() }
    return New-Module -Name CngUdpTupleV1BoundReader -ArgumentList $initial -ScriptBlock {
        param($Initial)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        $script:CngUdpTupleV1ReadPlan = $Initial.Plan
        foreach ($definition in $Initial.Definitions) { . ([scriptblock]::Create($definition)) }
        function Get-CngS5157V2Window { return $script:CngUdpTupleV1ReadPlan.Window }
        Export-ModuleMember
    }
}

function Complete-CngUdpTupleV1SecurityExport {
    param($Module, $Metadata, $Backend, [scriptblock]$ReadSaved)

    $export = $null
    $exportError = $null
    try {
        $json = & $Module { param($m, $b, $read) New-CngS5157V2Envelope $m $b $read } $Metadata $Backend $ReadSaved
        $export = Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $json -ErrorAction Stop
    } catch {
        $exportError = & $Module { param($err) Get-CngS5157V2Error $err 'Export' } $_
    }
    return [ordered]@{
        Schema = 'CNG_UDP_TUPLE_AUDIT_SECURITY5157_V1'
        Nonce = $Metadata.Nonce
        SourceSha256 = $Metadata.SourceSha256
        CoreSourceSha256 = $Metadata.CoreSourceSha256
        Complete = ($null -ne $export -and $export.Finalization.ReaderCompleteAfterExport -eq $true)
        Window = $Metadata.Window
        Diagnostic = $Metadata.Diagnostic
        PostGuestGuardPassed = $Metadata.PostGuestGuardPassed
        SourcesUnchanged = $Metadata.SourcesUnchanged
        Finalization = $(if ($null -ne $export) { $export.Finalization })
        ExportError = $exportError
        Files = @(if ($null -ne $export) { $export.Files })
        HardDeadline = $false; ProcessIdentityProved = $false; ProductionAuthorized = $false
    }
}

function Invoke-CngUdpTupleV1ReadSecurity {
    param($Window, [string]$ExpectedNonce, [string]$StageRoot, $NativeContained, $PolicyRestored,
        [string]$ExpectedAdapterSha256)

    if ($NativeContained -isnot [bool] -or -not $NativeContained -or
        $PolicyRestored -isnot [bool] -or -not $PolicyRestored) {
        throw 'UDP_TUPLE_V1_SECURITY_REQUIRES_CONTAINMENT_AND_RESTORATION'
    }
    $plan = New-CngUdpTupleV1SecurityPlan $Window $ExpectedNonce
    if ($ExpectedAdapterSha256 -cnotmatch '\A[A-F0-9]{64}\z' -or
        $StageRoot -cne ('C:\Users\Kleecat\AppData\Local\CNG-UdpTuple-Audit-V1-' + $ExpectedNonce)) {
        throw 'UDP_TUPLE_V1_SECURITY_STAGE_BINDING'
    }
    Assert-CngUdpTupleV1SecurityDirectory $StageRoot

    $coreHash = '8589DC80DA007F625C46B5EAD9FFB8F5C85601A80FBA7777191D86B51EA2AD9E'
    $adapterPath = Join-Path $StageRoot 'A750P0-UDP-TUPLE-AUDIT-V1-SECURITY5157.ps1'
    $corePath = Join-Path $StageRoot 'A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST.ps1'
    $directory = Join-Path $StageRoot 'security5157'
    $adapterPin = $null
    $corePin = $null
    try {
        $adapterPin = Open-CngUdpTupleV1SecurityPinnedSource $adapterPath $ExpectedAdapterSha256
        $corePin = Open-CngUdpTupleV1SecurityPinnedSource $corePath $coreHash
        $module = New-CngUdpTupleV1SecurityModule $corePin.Bytes $plan

        $capture = & $module {
            param($Directory)
            $before = Get-CngS5157V2GuestFacts
            Assert-CngS5157V2GuestFacts $before
            Assert-CngS5157V2NoReparse $Directory
            if ([IO.Directory]::Exists($Directory) -or [IO.File]::Exists($Directory)) {
                throw 'UDP_TUPLE_V1_SECURITY_STAGE_EXISTS'
            }
            $null = New-Item -Path $Directory -ItemType Directory -ErrorAction Stop
            Assert-CngS5157V2NoReparse $Directory
            $watch = [Diagnostics.Stopwatch]::new()
            $saveCommand = Get-Command Save-CngS5157V2Bytes -CommandType Function
            $hashCommand = Get-Command Get-CngS5157V2Hash -CommandType Function
            $reparseCommand = Get-Command Assert-CngS5157V2NoReparse -CommandType Function
            $backend = @{
                Now = { if (-not $watch.IsRunning) { $watch.Start() }; return $watch.ElapsedMilliseconds }.GetNewClosure()
                Create = {
                    param($XPath)
                    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new('Security', [Diagnostics.Eventing.Reader.PathType]::LogName, $XPath)
                    $query.ReverseDirection = $false
                    $query.TolerateQueryErrors = $false
                    return [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
                }
                BatchSize = { param($Reader); return $Reader.BatchSize }
                Read = { param($Reader, [int]$TimeoutMs); return $Reader.ReadEvent([TimeSpan]::FromMilliseconds($TimeoutMs)) }
                ToXml = { param($Record); return $Record.ToXml() }
                Save = { param($Name, [byte[]]$Bytes); return & $saveCommand $Directory $Name $Bytes $hashCommand $reparseCommand }.GetNewClosure()
                DisposeRecord = { param($Record); $Record.Dispose() }
                DisposeReader = { param($Reader); $Reader.Dispose() }
                Runtime = {
                    $assembly = [Diagnostics.Eventing.Reader.EventLogReader].Assembly
                    return [ordered]@{ PowerShellVersion = $PSVersionTable.PSVersion.ToString(); ClrVersion = [Environment]::Version.ToString()
                        EventLogReaderAssembly = $assembly.FullName; EventLogReaderAssemblyVersion = $assembly.GetName().Version.ToString() }
                }
            }
            $diagnostic = Invoke-CngS5157V2Core $null $backend
            $after = $null
            $guestGuardPassed = $false
            try {
                $after = Get-CngS5157V2GuestFacts
                Assert-CngS5157V2GuestFacts $after
                $guestGuardPassed = $true
            } catch {
                $diagnostic.CleanupErrors += @(Get-CngS5157V2Error $_ 'PostGuestGuard')
                $diagnostic.Complete = $false
            }
            $readSaved = {
                param($Name)
                if ($Name -cnotmatch '\A(?:metadata\.json|record-0[0-5][0-9]\.xml|record-06[0-3]\.xml)\z') {
                    throw 'UDP_TUPLE_V1_SECURITY_EXPORT_FILENAME'
                }
                $null = & $reparseCommand $Directory
                $path = Join-Path $Directory $Name
                if (([IO.File]::GetAttributes($path) -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint))) {
                    throw 'UDP_TUPLE_V1_SECURITY_EXPORT_FILE'
                }
                $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                try {
                    $maximum = if ($Name -ceq 'metadata.json') { 262144 } else { 32768 }
                    if ($stream.Length -gt $maximum) { throw 'UDP_TUPLE_V1_SECURITY_EXPORT_BOUND' }
                    $buffer = [IO.MemoryStream]::new()
                    try { $stream.CopyTo($buffer); return ,($buffer.ToArray()) } finally { $buffer.Dispose() }
                } finally { $stream.Dispose() }
            }.GetNewClosure()
            return @{ Before = $before; After = $after; GuestGuardPassed = $guestGuardPassed
                Diagnostic = $diagnostic; Backend = $backend; ReadSaved = $readSaved }
        } $directory

        $sourcesUnchanged = $false
        try {
            Assert-CngUdpTupleV1SecurityDirectory $StageRoot
            Assert-CngUdpTupleV1SecurityDirectory $directory
            $null = Read-CngUdpTupleV1SecurityPinnedSource $adapterPin.Stream $ExpectedAdapterSha256
            $null = Read-CngUdpTupleV1SecurityPinnedSource $corePin.Stream $coreHash
            $sourcesUnchanged = $true
            $expected = @($capture.Diagnostic.Records | ForEach-Object { $_.Name })
            $children = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)
            if ($children.Count -ne $expected.Count) { throw 'UDP_TUPLE_V1_SECURITY_UNEXPECTED_STAGE_ENTRY' }
            foreach ($child in $children) {
                if ($child.PSIsContainer -or $child.Name -cnotin $expected -or ($child.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw 'UDP_TUPLE_V1_SECURITY_UNEXPECTED_STAGE_ENTRY'
                }
            }
        } catch {
            $cleanup = & $module { param($err) Get-CngS5157V2Error $err 'StageOrSourceRecheck' } $_
            $capture.Diagnostic.CleanupErrors += @($cleanup)
            $capture.Diagnostic.Complete = $false
        }
        $metadata = [ordered]@{
            Schema = 'CNG_UDP_TUPLE_AUDIT_SECURITY5157_METADATA_V1'; Nonce = $ExpectedNonce
            SourceSha256 = $ExpectedAdapterSha256; CoreSourceSha256 = $coreHash; Window = $plan.Window
            Diagnostic = $capture.Diagnostic; GuestBefore = $capture.Before; GuestAfter = $capture.After
            PostGuestGuardPassed = $capture.GuestGuardPassed; SourcesUnchanged = $sourcesUnchanged
            GuestSavedRenderedBytes = $true; HardDeadline = $false
            ProcessIdentityProved = $false; ProductionAuthorized = $false
        }
        return Complete-CngUdpTupleV1SecurityExport $module $metadata $capture.Backend $capture.ReadSaved
    } finally {
        if ($null -ne $corePin) { $corePin.Stream.Dispose() }
        if ($null -ne $adapterPin) { $adapterPin.Stream.Dispose() }
    }
}
