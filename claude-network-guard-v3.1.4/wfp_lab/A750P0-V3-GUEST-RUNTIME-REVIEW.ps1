# Source-only V3 Guest operation. No runtime approval is recorded in this file.
# The HOST must independently verify the exact VM, package and rescue scope.
[CmdletBinding()]
param(
    [string]$PackageRoot = '',
    [string]$RunNonce = '',
    [string]$ScopeDigest = '',
    [string]$ApprovalReference = '',
    [string]$ExpectedPackageManifestSha256 = ''
)

# Deliberately the first executable decision: no OS query, file write, compiler
# or candidate invocation is reachable while this separate runtime gate is shut.
$RuntimeAuthorization = 'NOT_GRANTED'
if ($RuntimeAuthorization -cne 'GRANTED') {
    throw 'A750P0_V3_RUNTIME_NOT_GRANTED'
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ExpectedManifestSha256 = '8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79'
$ExpectedRuntimeReviewSha256 = '01F51FC09F4818B687F2F0F85D7369F8D1AF8751D349DF687D567AD5F33C4F8D'
$ExpectedScopeDigest = '7BD9EF3C949E1F3BA085B462AB7448B418B636AF6100F91B3D4D584C52FC28F4'

function Get-V3RuntimeSha256 {
    param([byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Assert-V3RuntimeArguments {
    param([string]$Nonce, [string]$Digest, [string]$Reference, [string]$PackageHash)
    if ($Nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $Digest -cnotmatch '^[A-F0-9]{64}$' -or
        $PackageHash -cnotmatch '^[A-F0-9]{64}$' -or
        $Reference -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}$') {
        throw 'V3_RUNTIME_ARGUMENTS_INVALID'
    }
}

function Assert-V3RuntimeLocalPath {
    param([string]$Path)
    # Paths enter a fixed cmd file. Reject expansion/metacharacters, UNC/device
    # paths and alternate streams instead of trying to quote an arbitrary shell.
    if ($Path -cnotmatch '^[A-Za-z]:\\' -or
        $Path.Substring(2).Contains(':') -or $Path -match '[%!^&|<>"\r\n]' -or
        $Path.EndsWith(' ') -or $Path.EndsWith('.')) {
        throw 'V3_RUNTIME_LOCAL_PATH_INVALID'
    }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not [string]::Equals($Path.TrimEnd('\'), $full.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'V3_RUNTIME_PATH_NOT_CANONICAL'
    }
    $itemPath = $full
    while (-not [string]::IsNullOrEmpty($itemPath)) {
        if (Test-Path -LiteralPath $itemPath) {
            $item = Get-Item -LiteralPath $itemPath -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'V3_RUNTIME_REPARSE_PATH_REJECTED'
            }
        }
        $parent = [IO.Path]::GetDirectoryName($itemPath)
        if ($parent -ceq $itemPath) { break }
        $itemPath = $parent
    }
    return $full
}

function Remove-V3RuntimeBarrier {
    param([byte[]]$Bytes)
    $utf8 = New-Object Text.UTF8Encoding($false, $true)
    $text = $utf8.GetString($Bytes)
    $barrier = '#error CNG_A750P0_WRITER_NOT_READY: V3 integration is not writer-compiled, runtime-reviewed, or authorized; hard deadline and attribution remain unproved.' + "`n"
    $context = "#if defined(CNG_ENABLE_LAB_APPLY)`n"
    $index = $text.IndexOf($barrier, [StringComparison]::Ordinal)
    if ($index -lt 0 -or $text.LastIndexOf($barrier, [StringComparison]::Ordinal) -ne $index -or
        ([regex]::Matches($text, '#error CNG_A750P0_WRITER_NOT_READY:')).Count -ne 1 -or
        $index -lt $context.Length -or -not $text.Substring(0, $index).EndsWith($context, [StringComparison]::Ordinal)) {
        throw 'V3_RUNTIME_EXACT_SINGLE_BARRIER_REQUIRED'
    }
    $barrierBytes = $utf8.GetBytes($barrier)
    if ($barrierBytes.Length -ne 155) { throw 'V3_RUNTIME_BARRIER_LENGTH_CHANGED' }
    $offset = $utf8.GetByteCount($text.Substring(0, $index))
    $copy = New-Object byte[] ($Bytes.Length - $barrierBytes.Length)
    [Buffer]::BlockCopy($Bytes, 0, $copy, 0, $offset)
    [Buffer]::BlockCopy($Bytes, $offset + $barrierBytes.Length, $copy, $offset, $Bytes.Length - $offset - $barrierBytes.Length)
    $restored = New-Object byte[] $Bytes.Length
    [Buffer]::BlockCopy($copy, 0, $restored, 0, $offset)
    [Buffer]::BlockCopy($barrierBytes, 0, $restored, $offset, $barrierBytes.Length)
    [Buffer]::BlockCopy($copy, $offset, $restored, $offset + $barrierBytes.Length, $copy.Length - $offset)
    if ((Get-V3RuntimeSha256 $restored) -cne (Get-V3RuntimeSha256 $Bytes)) {
        throw 'V3_RUNTIME_SOURCE_DELTA_NOT_EXACT'
    }
    return ,$copy
}

function Assert-V3RuntimeGuestFacts {
    param($Facts)
    if ($Facts.Manufacturer -cne 'Microsoft Corporation' -or $Facts.Model -cne 'Virtual Machine' -or
        $Facts.ComputerName -cne 'DESKTOP-PKUS0NG' -or $Facts.Build -cne '26300' -or
        $Facts.PhysicalNICs -ne 0 -or $Facts.IsAdministrator -ne $true -or
        $Facts.TimeZone -cne 'China Standard Time') {
        throw 'V3_RUNTIME_NOT_EXACT_OFFLINE_GUEST'
    }
}

function Get-V3RuntimeGuestFacts {
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return [pscustomobject]@{
        Manufacturer = [string]$system.Manufacturer
        Model = [string]$system.Model
        ComputerName = [string]$env:COMPUTERNAME
        Build = [string]$os.BuildNumber
        PhysicalNICs = @(Get-NetAdapter -Physical -ErrorAction Stop).Count
        IsAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        TimeZone = [TimeZoneInfo]::Local.Id
        Utc = [DateTime]::UtcNow.ToString('o')
        LocalTime = [DateTimeOffset]::Now.ToString('o')
    }
}

function Write-V3RuntimeNewJson {
    param([string]$Path, $Value)
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($Value | ConvertTo-Json -Depth 20) + "`n")
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush() }
    finally { $stream.Dispose() }
}

function Close-V3RuntimeDisposable {
    param([object]$Value, [string]$Label, [object]$CleanupErrors)
    if ($null -eq $Value) { return }
    try { $Value.Dispose() }
    catch {
        $message = [string]$_.Exception.Message
        if ($message.Length -gt 512) { $message = $message.Substring(0,498) + '...[truncated]' }
        $CleanupErrors.Add($Label + ':' + $message)
    }
}

function Get-V3RuntimeRawTextEvidence {
    param([string]$Directory, [string]$Nonce, [string]$Digest, [string]$Reference, [bool]$OwnedRunCreated)
    # This small return-channel copy is independent of later full-text export.
    # Fixed filenames only; never include a binary, arbitrary path or credential.
    $names = @('candidate.stdout.txt','candidate.stderr.txt','build.stdout.txt','build.stderr.txt')
    $perFileLimit = 262144
    $totalLimit = 1048576
    $files = New-Object 'Collections.Generic.List[object]'
    foreach ($name in $names) {
        $files.Add([pscustomobject]@{
            Name=$name; State='NotObserved'; ObservedBytes=$null; CapturedBytes=0
            CapturedSha256=$null; ContentBase64=$null; Truncated=$false; Error=$null
        })
    }
    $rootFailure = $null
    if ($OwnedRunCreated) {
        try {
            if ($Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Digest -cnotmatch '^[A-F0-9]{64}$' -or
                $Reference -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}$') {
                throw 'V3_RUNTIME_RAW_EVIDENCE_ARGUMENTS'
            }
            $full = Assert-V3RuntimeLocalPath $Directory
            if ([IO.Path]::GetFileName($full) -cne ('CNG-A750P0-V3-Run-' + $Nonce) -or
                -not (Test-Path -LiteralPath $full -PathType Container)) {
                throw 'V3_RUNTIME_RAW_EVIDENCE_DIRECTORY'
            }
            $ownerPath = Join-Path $full 'owner.json'
            $null = Assert-V3RuntimeLocalPath $ownerPath
            $ownerPin = $null
            $ownerFailure = $null
            try {
                $ownerPin = [IO.File]::Open($ownerPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                if ($ownerPin.Length -gt 4096) { throw 'V3_RUNTIME_RAW_EVIDENCE_OWNER_SIZE' }
                $owner = [IO.File]::ReadAllText($ownerPath) | ConvertFrom-Json -ErrorAction Stop
                if ($owner.RunNonce -cne $Nonce -or $owner.ScopeDigest -cne $Digest -or
                    $owner.ApprovalReference -cne $Reference) { throw 'V3_RUNTIME_RAW_EVIDENCE_OWNER_BINDING' }
            } catch { $ownerFailure = [string]$_.Exception.Message }
            finally {
                if ($null -ne $ownerPin) {
                    try { $ownerPin.Dispose() }
                    catch {
                        $ownerFailure = [string]$ownerFailure + '; OWNER_PIN_CLEANUP: ' + [string]$_.Exception.Message
                    }
                }
            }
            if ($null -ne $ownerFailure) { throw $ownerFailure }
        } catch { $rootFailure = [string]$_.Exception.Message }
        if ($null -ne $rootFailure) {
            if ($rootFailure.Length -gt 512) { $rootFailure = $rootFailure.Substring(0,498) + '...[truncated]' }
            foreach ($record in $files) { $record.State='Error'; $record.Error=$rootFailure }
        } else {
            foreach ($record in $files) {
                $stream = $null
                $failure = $null
                try {
                    $path = Join-Path $full $record.Name
                    # Validate local canonical paths and all visible reparse
                    # ancestors before reading or reporting file absence.
                    $null = Assert-V3RuntimeLocalPath $path
                    if (-not (Test-Path -LiteralPath $path)) {
                        $record.State = 'Missing'
                    } else {
                        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
                            throw 'V3_RUNTIME_RAW_EVIDENCE_NOT_FILE'
                        }
                        $stream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                        $record.ObservedBytes = [long]$stream.Length
                        $count = [int][Math]::Min([long]$perFileLimit,[long]$stream.Length)
                        $bytes = New-Object byte[] $count
                        $offset = 0
                        while ($offset -lt $count) {
                            $read = $stream.Read($bytes,$offset,$count - $offset)
                            if ($read -le 0) { throw 'V3_RUNTIME_RAW_EVIDENCE_SHORT_READ' }
                            $offset += $read
                        }
                        if ($stream.Length -ne $record.ObservedBytes) { throw 'V3_RUNTIME_RAW_EVIDENCE_LENGTH_CHANGED' }
                        $record.CapturedBytes = $count
                        $record.CapturedSha256 = Get-V3RuntimeSha256 $bytes
                        $record.ContentBase64 = [Convert]::ToBase64String($bytes)
                        $record.Truncated = ($record.ObservedBytes -gt $perFileLimit)
                        $record.State = $(if ($record.Truncated) { 'Truncated' } else { 'Captured' })
                    }
                } catch { $failure = [string]$_.Exception.Message }
                finally {
                    if ($null -ne $stream) {
                        try { $stream.Dispose() }
                        catch {
                            $failure = [string]$failure + '; TEXT_PIN_CLEANUP: ' + [string]$_.Exception.Message
                        }
                    }
                }
                if ($null -ne $failure) {
                    if ($failure.Length -gt 512) { $failure = $failure.Substring(0,498) + '...[truncated]' }
                    $record.State='Error'; $record.CapturedBytes=0; $record.CapturedSha256=$null
                    $record.ContentBase64=$null; $record.Truncated=$false; $record.Error=$failure
                }
            }
        }
    }
    $total = 0
    foreach ($record in $files) { $total += $record.CapturedBytes }
    [pscustomobject]@{
        Schema='CNG_A750P0_V3_INLINE_TEXT_EVIDENCE_V1'; RunNonce=$Nonce; ScopeDigest=$Digest
        PerFileLimitBytes=$perFileLimit; TotalLimitBytes=$totalLimit; TotalCapturedBytes=$total
        Complete=(@($files | Where-Object { $_.State -cne 'Captured' }).Count -eq 0)
        Files=@($files.ToArray())
    }
}

function Get-V3RuntimeSourceNames {
    return @(
        'a750p0_matrix.hpp', 'a750p0_matrix_test.cpp',
        'a750p0_sixkey_recovery.hpp', 'a750p0_sixkey_recovery_test.cpp',
        'a750p0_sixkey_recovery_windows.hpp', 'a750p0_sixkey_recovery_windows_compile.cpp',
        'a750p0_supervised_worker_windows.hpp', 'a750p0_supervised_worker_fixture.cpp',
        'a750p0_experiment.hpp', 'a750p0_experiment_test.cpp',
        'a750p0_owned_listener_windows.hpp', 'a750p0_owned_listener_windows_compile.cpp',
        'a750p0_event_attribution.hpp', 'a750p0_event_attribution_test.cpp',
        'a750p0_event_attribution_windows.hpp', 'a750p0_event_attribution_windows_compile.cpp'
    )
}

function Assert-V3RuntimePackage {
    param([string]$Root, [string]$PackageHash, [string]$ManifestHash, [string]$ReviewHash, [string]$Digest)
    $indexPath = Join-Path $Root 'package.json'
    if ((Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($indexPath))) -cne $PackageHash) {
        throw 'V3_RUNTIME_PACKAGE_INDEX_IDENTITY'
    }
    $index = [IO.File]::ReadAllText($indexPath) | ConvertFrom-Json
    if ($index.schema -cne 'CNG_A750P0_V3_RUNTIME_SOURCE_BUNDLE_V1' -or $index.scope_digest -cne $Digest) {
        throw 'V3_RUNTIME_PACKAGE_SCOPE_CHANGED'
    }
    foreach ($entry in @(Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction Stop)) {
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'V3_RUNTIME_PACKAGE_REPARSE_ENTRY'
        }
    }
    $actual = @(Get-ChildItem -LiteralPath $Root -File -Recurse -Force -ErrorAction Stop |
        ForEach-Object { $_.FullName.Substring($Root.TrimEnd('\').Length + 1).Replace('\', '/') })
    $expected = @('package.json') + @($index.files.PSObject.Properties.Name)
    if ($actual.Count -ne $expected.Count) { throw 'V3_RUNTIME_PACKAGE_FILE_SET' }
    foreach ($relative in $expected) {
        if ($relative -eq 'package.json') { continue }
        if ($relative -cnotmatch '^[A-Za-z0-9_./-]+$' -or $relative.Split('/') -ccontains '..' -or
            $relative.StartsWith('/') -or $actual -cnotcontains $relative) {
            throw 'V3_RUNTIME_PACKAGE_RELATIVE_PATH'
        }
        $path = Join-Path $Root $relative.Replace('/', '\')
        $null = Assert-V3RuntimeLocalPath $path
        $bytes = [IO.File]::ReadAllBytes($path)
        $pin = $index.files.PSObject.Properties[$relative].Value
        if ($pin.sha256 -cne (Get-V3RuntimeSha256 $bytes) -or [long]$pin.bytes -ne $bytes.Length) {
            throw ('V3_RUNTIME_PACKAGE_INPUT_CHANGED:' + $relative)
        }
    }
    $manifestPath = Join-Path $Root 'a750p0_shared_core_manifest.json'
    $reviewPath = Join-Path $Root 'a750p0_v3_runtime_review.json'
    if ((Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($manifestPath))) -cne $ManifestHash -or
        (Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($reviewPath))) -cne $ReviewHash) {
        throw 'V3_RUNTIME_REVIEWED_DOCUMENT_IDENTITY'
    }
    $manifest = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
    $sourceNames = @(Get-V3RuntimeSourceNames)
    if ($manifest.schema -cne 'CNG_A750P0_SHARED_CORE_SOURCE_V1' -or
        @($manifest.sources.PSObject.Properties).Count -ne $sourceNames.Count) {
        throw 'V3_RUNTIME_SHARED_SOURCE_SCHEMA'
    }
    $records = @{}
    foreach ($name in $sourceNames) {
        if (@($manifest.sources.PSObject.Properties.Name) -cnotcontains $name) {
            throw 'V3_RUNTIME_SHARED_SOURCE_SET'
        }
        $records[$name] = $manifest.sources.PSObject.Properties[$name].Value
    }
    $records['wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp'] = $manifest.v3_candidate
    foreach ($name in $records.Keys) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $Root $name.Replace('/', '\')))
        if ($records[$name].sha256 -cne (Get-V3RuntimeSha256 $bytes) -or
            [long]$records[$name].bytes -ne $bytes.Length) {
            throw ('V3_RUNTIME_SOURCE_IDENTITY:' + $name)
        }
    }
    return $records
}

function New-V3RuntimeStartInfo {
    param([string]$Exe, [string]$Directory)
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = '--lab-apply'
    $info.WorkingDirectory = $Directory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.EnvironmentVariables['CNG_VM_LAB'] = 'I_ACKNOWLEDGE_ISOLATED_VM'
    return $info
}

function Get-V3RuntimeExitDisposition {
    param([Nullable[int]]$Code, [bool]$TimedOut)
    if ($TimedOut) { return 'TIMEOUT_RECOVERY_UNVERIFIED' }
    if ($null -eq $Code) { return 'NOT_EXECUTED' }
    if ($Code -eq 3) { return 'INCONCLUSIVE_BEHAVIOR_REQUIRES_EVIDENCE_REVIEW' }
    if ($Code -eq 2) { return 'FAILED_OR_INCOMPLETE' }
    return 'UNEXPECTED_EXIT_NOT_ACCEPTED'
}

function Assert-V3RuntimePe {
    param([byte[]]$Bytes)
    if ($Bytes.Length -lt 512 -or $Bytes[0] -ne 77 -or $Bytes[1] -ne 90) { throw 'V3_RUNTIME_PE_DOS_HEADER' }
    $pe = [BitConverter]::ToUInt32($Bytes, 60)
    if ($pe -lt 64 -or $pe -gt $Bytes.Length - 144 -or
        [BitConverter]::ToUInt32($Bytes, $pe) -ne 17744 -or
        [BitConverter]::ToUInt16($Bytes, $pe + 4) -ne 34404) { throw 'V3_RUNTIME_PE_AMD64_HEADER' }
    $sections = [BitConverter]::ToUInt16($Bytes, $pe + 6)
    $optionalBytes = [BitConverter]::ToUInt16($Bytes, $pe + 20)
    $optional = $pe + 24
    $table = $optional + $optionalBytes
    if ($sections -lt 1 -or $optionalBytes -lt 112 -or $table + $sections * 40 -gt $Bytes.Length -or
        ([BitConverter]::ToUInt16($Bytes, $pe + 22) -band 2) -ne 2 -or
        [BitConverter]::ToUInt16($Bytes, $optional) -ne 523 -or
        [BitConverter]::ToUInt16($Bytes, $optional + 68) -ne 3 -or
        ([BitConverter]::ToUInt16($Bytes, $optional + 70) -band 320) -ne 320) {
        throw 'V3_RUNTIME_PE_FORMAT_OR_MITIGATIONS'
    }
    $entry = [BitConverter]::ToUInt32($Bytes, $optional + 16)
    $entryVerified = $false
    for ($i = 0; $i -lt $sections; $i++) {
        $section = $table + $i * 40
        $start = [BitConverter]::ToUInt32($Bytes, $section + 12)
        $size = [Math]::Max([BitConverter]::ToUInt32($Bytes, $section + 8), [BitConverter]::ToUInt32($Bytes, $section + 16))
        if ($entry -ne 0 -and $entry -ge $start -and [uint64]$entry -lt [uint64]$start + $size -and
            ([BitConverter]::ToUInt32($Bytes, $section + 36) -band 536870912) -ne 0) { $entryVerified = $true }
    }
    if (-not $entryVerified) { throw 'V3_RUNTIME_PE_ENTRY_NOT_EXECUTABLE' }
}

function Assert-V3RuntimeImports {
    param([string]$Imports, [string]$Exports)
    if ($Imports.Length -gt 1048576 -or $Exports.Length -gt 1048576 -or
        -not $Imports.Contains('Section contains the following imports:') -or
        ([regex]::Matches($Imports, '(?m)^Dump of file (.+)\r?$')).Count -ne 1 -or
        $Imports -cnotmatch '(?m)^Dump of file .*CNG-A750P0-Candidate-V3[.]exe\r?$' -or
        $Exports -cnotmatch '(?m)^\s+ordinal\s+hint\s+RVA\s+name\s*\r?$' -or
        ([regex]::Matches($Exports, '(?m)^Dump of file (.+)\r?$')).Count -ne 1 -or
        $Exports -notmatch '(?im)^Dump of file .*\\ws2_32[.]dll\r?$' -or
        -not $Exports.Contains('File Type: DLL') -or $Exports -notmatch '(?i)exports for WS2_32[.]dll') {
        throw 'V3_RUNTIME_IMPORT_EXPORT_DUMP_SHAPE'
    }
    $exportMap = @{}
    foreach ($line in ($Exports -split "`n")) {
        if ($line -cmatch '^\s+(\d+)\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)(?:\s+=\s+\S+)?\s*$') {
            $ordinal = [int]$Matches[1]; $name = [string]$Matches[2]
            if ($ordinal -lt 1 -or $ordinal -gt 65535) { throw 'V3_RUNTIME_EXPORT_ORDINAL_RANGE' }
            if (-not $exportMap.ContainsKey($ordinal)) { $exportMap[$ordinal] = New-Object 'Collections.Generic.HashSet[string]' }
            if (-not $exportMap[$ordinal].Add($name)) { throw 'V3_RUNTIME_DUPLICATE_EXPORT' }
        }
    }
    if ($exportMap.Count -eq 0) { throw 'V3_RUNTIME_EXPORT_NAMES_MISSING' }
    $allowedDlls = @('kernel32.dll', 'kernelbase.dll', 'advapi32.dll', 'fwpuclnt.dll', 'rpcrt4.dll',
        'iphlpapi.dll', 'ws2_32.dll', 'ucrtbase.dll', 'vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll')
    $required = @('FwpmEngineOpen0', 'FwpmEngineClose0', 'FwpmFilterAdd0', 'FwpmProviderAdd0',
        'FwpmSubLayerAdd0', 'FwpmTransactionCommit0', 'FwpmNetEventEnum2', 'CreateProcessW',
        'CreateJobObjectW', 'UpdateProcThreadAttribute', 'QueryInformationJobObject', 'WSAStartup',
        'WSASocketW', 'GetExtendedTcpTable', 'GetExtendedUdpTable')
    $forbidden = '^(?:FwpmEngineSetOption\d*|FwpmNetEventSubscribe\d*|AuditSetSystemPolicy|Reg(?:Set|Create|Delete|Replace|Restore|Load|UnLoad|Save|Flush)\w*|(?:OpenSCManager|CreateService|ChangeServiceConfig|StartService|ControlService|DeleteService)\w*|ShellExecute\w*|WinExec|WinHttp\w*|Internet\w*|URLDownload\w*)$'
    $symbols = New-Object 'Collections.Generic.HashSet[string]'
    $dllCount = 0; $currentDll = ''
    foreach ($line in ($Imports -split "`n")) {
        if ($line.Trim().ToLowerInvariant().EndsWith('.dll')) {
            if ($line -notmatch '^\s+([A-Za-z0-9_.-]+[.]dll)\s*$') { throw 'V3_RUNTIME_IMPORT_DLL_SHAPE' }
            $currentDll = $Matches[1].ToLowerInvariant(); $dllCount++
            if ($allowedDlls -cnotcontains $currentDll -and $currentDll -cnotmatch '^api-ms-win-crt-[a-z0-9-]+-l1-1-0[.]dll$') {
                throw 'V3_RUNTIME_UNEXPECTED_IMPORT_DLL'
            }
        }
        if ($line -cmatch '^\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*$') {
            $null = $symbols.Add([string]$Matches[1])
        }
        if ($line -cmatch '^\s+Ordinal\s+(\d+)\s*$') {
            $ordinal = [int]$Matches[1]
            if ($currentDll -cne 'ws2_32.dll' -or -not $exportMap.ContainsKey($ordinal) -or $exportMap[$ordinal].Count -ne 1) {
                throw 'V3_RUNTIME_UNRESOLVED_ORDINAL_IMPORT'
            }
            foreach ($name in $exportMap[$ordinal]) { $null = $symbols.Add($name) }
        }
    }
    if ($dllCount -eq 0) { throw 'V3_RUNTIME_IMPORT_DLLS_MISSING' }
    foreach ($symbol in $symbols) { if ($symbol -match $forbidden) { throw ('V3_RUNTIME_FORBIDDEN_IMPORT:' + $symbol) } }
    foreach ($symbol in $required) { if (-not $symbols.Contains($symbol)) { throw ('V3_RUNTIME_REQUIRED_IMPORT_MISSING:' + $symbol) } }
}

Assert-V3RuntimeArguments $RunNonce $ScopeDigest $ApprovalReference $ExpectedPackageManifestSha256
if ($ExpectedManifestSha256 -cnotmatch '^[A-F0-9]{64}$' -or
    $ExpectedRuntimeReviewSha256 -cnotmatch '^[A-F0-9]{64}$' -or
    $ExpectedScopeDigest -cnotmatch '^[A-F0-9]{64}$' -or $ScopeDigest -cne $ExpectedScopeDigest) {
    throw 'V3_RUNTIME_REVIEW_PINS_NOT_FINALIZED'
}

$primaryError = $null
$cleanupErrors = New-Object 'Collections.Generic.List[string]'
$evidenceDirectory = $null
$candidate = $null
$candidatePin = $null
$buildProcess = $null
$candidateStarted = $false; $buildStarted = $false
$outStream = $null; $errStream = $null; $buildOutStream = $null; $buildErrStream = $null
$outTask = $null; $errTask = $null; $buildOutTask = $null; $buildErrTask = $null
$exitCode = $null
$timedOut = $false
$buildTimedOut = $false
$before = $null
$after = $null
$postGuardPassed = $false
$exeHash = $null
$objHash = $null
$exePath = $null
$processId = $null
$creationFileTime = $null
$ownedRunCreated = $false
$artifactsRemoved = $false
$rescueRequired = $false
$ownerPath = $null
try {
    $before = Get-V3RuntimeGuestFacts
    Assert-V3RuntimeGuestFacts $before
    $PackageRoot = Assert-V3RuntimeLocalPath $PackageRoot
    $expectedPackageRoot = Join-Path $env:LOCALAPPDATA ('CNG-A750P0-V3-Package-' + $RunNonce)
    if (-not [string]::Equals($PackageRoot, $expectedPackageRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'V3_RUNTIME_PACKAGE_DESTINATION_MISMATCH'
    }
    $null = Assert-V3RuntimeLocalPath $env:LOCALAPPDATA
    $records = Assert-V3RuntimePackage $PackageRoot $ExpectedPackageManifestSha256 $ExpectedManifestSha256 $ExpectedRuntimeReviewSha256 $ScopeDigest
    $actualScript = [IO.Path]::GetFullPath($MyInvocation.MyCommand.Path)
    $expectedScript = Join-Path $PackageRoot 'wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
    if (-not [string]::Equals($actualScript, $expectedScript, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'V3_RUNTIME_DRIVER_NOT_REVIEWED_PACKAGE_COPY'
    }
    $targetProbe = Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'
    $otherProbe = Join-Path $env:LOCALAPPDATA 'CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe'
    foreach ($pair in @(
        @($targetProbe, '9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF'),
        @($otherProbe, 'E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE')
    )) {
        $null = Assert-V3RuntimeLocalPath $pair[0]
        if ((Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($pair[0]))) -cne $pair[1]) {
            throw 'V3_RUNTIME_EXISTING_PROBE_CHANGED'
        }
    }
    $toolRoot = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
    $devcmd = Join-Path $toolRoot 'Common7\Tools\VsDevCmd.bat'
    $cl = Join-Path $toolRoot 'VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe'
    $link = Join-Path $toolRoot 'VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
    $dumpbin = Join-Path $toolRoot 'VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe'
    $sdkInclude = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
    $sdkLib = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0'
    foreach ($path in @($devcmd, $cl, $link, $dumpbin)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'V3_RUNTIME_EXACT_TOOLCHAIN_MISSING' }
    }
    foreach ($path in @($sdkInclude, $sdkLib)) {
        if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw 'V3_RUNTIME_EXACT_SDK_MISSING' }
    }
    $evidenceDirectory = Join-Path $env:LOCALAPPDATA ('CNG-A750P0-V3-Run-' + $RunNonce)
    $null = Assert-V3RuntimeLocalPath $evidenceDirectory
    if (Test-Path -LiteralPath $evidenceDirectory) { throw 'V3_RUNTIME_RUN_ALREADY_EXISTS_NO_RETRY' }
    New-Item -ItemType Directory -Path $evidenceDirectory -ErrorAction Stop | Out-Null
    $ownerPath = Join-Path $evidenceDirectory 'owner.json'
    $owner = [pscustomobject]@{ RunNonce = $RunNonce; ScopeDigest = $ScopeDigest; ApprovalReference = $ApprovalReference }
    Write-V3RuntimeNewJson $ownerPath $owner
    $ownedRunCreated = $true
    Write-V3RuntimeNewJson (Join-Path $evidenceDirectory 'guest-before.json') $before
    Write-V3RuntimeNewJson (Join-Path $evidenceDirectory 'operation.json') ([pscustomobject]@{
        RunNonce = $RunNonce; ScopeDigest = $ScopeDigest; ApprovalReference = $ApprovalReference
        PackageManifestSha256 = $ExpectedPackageManifestSha256
        SharedManifestSha256 = $ExpectedManifestSha256; RuntimeReviewSha256 = $ExpectedRuntimeReviewSha256
        CompilerPath = $cl; CompilerFileVersion = (Get-Item -LiteralPath $cl).VersionInfo.FileVersion
        CompilerSha256 = Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($cl))
        Msvc = '14.44.35207'; WindowsSdk = '10.0.26100.0'; RunBudgetMs = 210000; BuildBudgetMs = 180000
        ActiveHardDeadlineProved = $false; ProductionAuthorized = $false
    })
    $sourceRoot = Join-Path $evidenceDirectory 'source'
    New-Item -ItemType Directory -Path $sourceRoot -ErrorAction Stop | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $sourceRoot 'wfp_lab') -ErrorAction Stop | Out-Null
    $candidateRelative = 'wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp'
    foreach ($relative in $records.Keys) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $PackageRoot $relative.Replace('/', '\')))
        if ($relative -ceq $candidateRelative) { $bytes = Remove-V3RuntimeBarrier $bytes }
        [IO.File]::WriteAllBytes((Join-Path $sourceRoot $relative.Replace('/', '\')), $bytes)
    }
    $temporarySource = Join-Path $sourceRoot $candidateRelative.Replace('/', '\')
    Write-V3RuntimeNewJson (Join-Path $evidenceDirectory 'source-delta.json') ([pscustomobject]@{
        OriginalSha256 = $records[$candidateRelative].sha256
        TemporarySha256 = Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($temporarySource))
        RemovedBytes = 155; RemovedDirectives = 1; SharedInputsUnchanged = 16
    })
    $exePath = Join-Path $evidenceDirectory 'CNG-A750P0-Candidate-V3.exe'
    $objPath = Join-Path $evidenceDirectory 'CNG-A750P0-Candidate-V3.obj'
    $buildCmd = Join-Path $evidenceDirectory 'build.cmd'
    $importsPath = Join-Path $evidenceDirectory 'writer-imports.txt'
    $exportsPath = Join-Path $evidenceDirectory 'winsock-exports.txt'
    $winsockPath = Join-Path $env:SystemRoot 'System32\ws2_32.dll'
    $winsockHash = Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($winsockPath))
    $commands = @(
        '@echo off', 'setlocal',
        ('call "{0}" -arch=x64 -host_arch=x64 -vcvars_ver=14.44.35207 -winsdk=10.0.26100.0 >nul' -f $devcmd),
        'if errorlevel 1 exit /b 70',
        'if not "%VCToolsVersion%"=="14.44.35207" exit /b 75',
        'if not "%WindowsSDKVersion%"=="10.0.26100.0\" exit /b 76',
        'set "CL="', 'set "_CL_="', 'set "LINK="', 'set "_LINK_="',
        ('"{0}" /nologo /W4 /WX /EHsc /std:c++17 /c /DCNG_ENABLE_LAB_APPLY /DCNG_ACK_LAB_BUILD /Fo"{1}" "{2}"' -f $cl, $objPath, $temporarySource),
        'if errorlevel 1 exit /b 71',
        ('"{0}" /nologo /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT /MANIFEST:EMBED /OUT:"{1}" "{2}" Fwpuclnt.lib Rpcrt4.lib Advapi32.lib Iphlpapi.lib Ws2_32.lib' -f $link, $exePath, $objPath),
        'if errorlevel 1 exit /b 72',
        ('"{0}" /imports "{1}" > "{2}"' -f $dumpbin, $exePath, $importsPath),
        'if errorlevel 1 exit /b 73',
        ('"{0}" /exports "{1}" > "{2}"' -f $dumpbin, $winsockPath, $exportsPath),
        'if errorlevel 1 exit /b 74', 'exit /b 0'
    )
    [IO.File]::WriteAllLines($buildCmd, [string[]]$commands, [Text.Encoding]::ASCII)
    $buildInfo = New-Object Diagnostics.ProcessStartInfo
    $buildInfo.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $buildInfo.Arguments = '/D /C ""' + $buildCmd + '""'
    $buildInfo.WorkingDirectory = $evidenceDirectory
    $buildInfo.UseShellExecute = $false
    $buildInfo.CreateNoWindow = $true
    $buildInfo.RedirectStandardOutput = $true
    $buildInfo.RedirectStandardError = $true
    $buildProcess = New-Object Diagnostics.Process
    $buildProcess.StartInfo = $buildInfo
    $buildOutStream = New-Object IO.FileStream((Join-Path $evidenceDirectory 'build.stdout.txt'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $buildErrStream = New-Object IO.FileStream((Join-Path $evidenceDirectory 'build.stderr.txt'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    if (-not $buildProcess.Start()) { throw 'V3_RUNTIME_BUILD_START_FAILED' }
    $buildStarted = $true
    $buildOutTask = $buildProcess.StandardOutput.BaseStream.CopyToAsync($buildOutStream)
    $buildErrTask = $buildProcess.StandardError.BaseStream.CopyToAsync($buildErrStream)
    if (-not $buildProcess.WaitForExit(180000)) {
        $buildTimedOut = $true
        $rescueRequired = $true
        $buildProcess.Kill()
        $null = $buildProcess.WaitForExit(3000)
        throw 'V3_RUNTIME_BUILD_TIMEOUT_HOST_RESCUE_REQUIRED'
    }
    if (-not $buildOutTask.Wait(3000) -or -not $buildErrTask.Wait(3000)) { throw 'V3_RUNTIME_BUILD_OUTPUT_INCOMPLETE' }
    $buildOutStream.Flush(); $buildErrStream.Flush()
    if ($buildOutStream.Length -gt 2097152 -or $buildErrStream.Length -gt 2097152) { throw 'V3_RUNTIME_BUILD_OUTPUT_LIMIT' }
    Write-V3RuntimeNewJson (Join-Path $evidenceDirectory 'build-result.json') ([pscustomobject]@{ ExitCode = $buildProcess.ExitCode; TimedOut = $false })
    if ($buildProcess.ExitCode -ne 0) { throw 'V3_RUNTIME_BUILD_FAILED_NO_RETRY' }
    foreach ($path in @($exePath, $objPath, $importsPath, $exportsPath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'V3_RUNTIME_BUILD_OUTPUT_MISSING' }
    }
    if ((Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($winsockPath))) -cne $winsockHash) {
        throw 'V3_RUNTIME_WINSOCK_DEPENDENCY_CHANGED'
    }
    Assert-V3RuntimePe ([IO.File]::ReadAllBytes($exePath))
    Assert-V3RuntimeImports ([IO.File]::ReadAllText($importsPath)) ([IO.File]::ReadAllText($exportsPath))
    # Revalidate every original and temporary input after the compiler returns.
    $null = Assert-V3RuntimePackage $PackageRoot $ExpectedPackageManifestSha256 $ExpectedManifestSha256 $ExpectedRuntimeReviewSha256 $ScopeDigest
    foreach ($relative in $records.Keys) {
        $original = [IO.File]::ReadAllBytes((Join-Path $PackageRoot $relative.Replace('/', '\')))
        if ($relative -ceq $candidateRelative) { $original = Remove-V3RuntimeBarrier $original }
        if ((Get-V3RuntimeSha256 $original) -cne (Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes((Join-Path $sourceRoot $relative.Replace('/', '\')))))) {
            throw 'V3_RUNTIME_TEMPORARY_SOURCE_CHANGED'
        }
    }
    $exeHash = Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($exePath))
    $objHash = Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($objPath))
    Write-V3RuntimeNewJson (Join-Path $evidenceDirectory 'build-identities.json') ([pscustomobject]@{
        ExePath = $exePath; ExeSha256 = $exeHash; ExeBytes = (Get-Item -LiteralPath $exePath).Length
        ObjectSha256 = $objHash
        ImportsSha256 = Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($importsPath))
        WinsockSha256 = $winsockHash; WinsockExportsSha256 = Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($exportsPath))
    })
    $candidatePin = New-Object IO.FileStream($exePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $fresh = Get-V3RuntimeGuestFacts
    Assert-V3RuntimeGuestFacts $fresh
    $candidate = New-Object Diagnostics.Process
    $candidate.StartInfo = New-V3RuntimeStartInfo $exePath $evidenceDirectory
    $outStream = New-Object IO.FileStream((Join-Path $evidenceDirectory 'candidate.stdout.txt'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $errStream = New-Object IO.FileStream((Join-Path $evidenceDirectory 'candidate.stderr.txt'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    if (-not $candidate.Start()) { throw 'V3_RUNTIME_CANDIDATE_START_FAILED' }
    $candidateStarted = $true
    $outTask = $candidate.StandardOutput.BaseStream.CopyToAsync($outStream)
    $errTask = $candidate.StandardError.BaseStream.CopyToAsync($errStream)
    $processId = $candidate.Id
    $creationFileTime = $candidate.StartTime.ToUniversalTime().ToFileTimeUtc()
    # The candidate is waiting for stdin. Publish the exact held-process identity
    # before supplying the confirmation which can allow the first WFP activity.
    Write-V3RuntimeNewJson (Join-Path $PackageRoot 'run-identity.json') ([pscustomobject]@{
        RunNonce = $RunNonce; ScopeDigest = $ScopeDigest; ProcessId = $processId
        CreationFileTime = $creationFileTime; ExePath = $exePath; ExeSha256 = $exeHash
    })
    $candidate.StandardInput.WriteLine('A750 P0 DRAFT - NOT APPROVED - NO RUN')
    $candidate.StandardInput.Close()
    if (-not $candidate.WaitForExit(210000)) {
        $timedOut = $true
        $rescueRequired = $true
        $candidate.Kill()
        if (-not $candidate.WaitForExit(5000)) { $cleanupErrors.Add('CANDIDATE_EXACT_HANDLE_EXIT_UNVERIFIED') }
        throw 'V3_RUNTIME_CANDIDATE_TIMEOUT_RECOVERY_UNVERIFIED'
    }
    $exitCode = [int]$candidate.ExitCode
    if (-not $outTask.Wait(3000) -or -not $errTask.Wait(3000)) { throw 'V3_RUNTIME_CANDIDATE_OUTPUT_INCOMPLETE' }
    $outStream.Flush(); $errStream.Flush()
    if ($outStream.Length -gt 2097152 -or $errStream.Length -gt 2097152) {
        throw 'V3_RUNTIME_CANDIDATE_OUTPUT_LIMIT'
    }
    if ($exitCode -ne 3) { throw 'V3_RUNTIME_CANDIDATE_FAILED_OR_UNEXPECTED_EXIT' }
} catch {
    $primaryError = [string]$_.Exception.Message
} finally {
    if ($null -ne $candidate -and $candidateStarted) {
        try {
            if (-not $candidate.HasExited) {
                $rescueRequired = $true
                $candidate.Kill()
                if (-not $candidate.WaitForExit(5000)) { $cleanupErrors.Add('CANDIDATE_FINAL_EXIT_UNVERIFIED') }
            }
        } catch { $rescueRequired = $true; $cleanupErrors.Add('CANDIDATE_CLEANUP:' + [string]$_.Exception.Message) }
    }
    Close-V3RuntimeDisposable $candidatePin 'CANDIDATE_PIN_CLEANUP' $cleanupErrors
    if ($null -ne $buildProcess -and $buildStarted) {
        try {
            if (-not $buildProcess.HasExited) {
                $rescueRequired = $true
                $buildProcess.Kill()
                $null = $buildProcess.WaitForExit(3000)
                $cleanupErrors.Add('BUILD_TERMINATED_SUBTREE_UNVERIFIED_HOST_RESCUE_REQUIRED')
            }
        } catch { $rescueRequired = $true; $cleanupErrors.Add('BUILD_CLEANUP:' + [string]$_.Exception.Message) }
    }
    # Capture raw bytes directly to exclusively created files. Partial output is
    # already on disk if the process or driver fails; no String re-encoding or
    # successful ReadToEnd result is needed to retain diagnostic evidence.
    foreach ($capture in @(@($outTask,$outStream,'CANDIDATE_STDOUT'), @($errTask,$errStream,'CANDIDATE_STDERR'),
            @($buildOutTask,$buildOutStream,'BUILD_STDOUT'), @($buildErrTask,$buildErrStream,'BUILD_STDERR'))) {
        if ($null -ne $capture[1]) {
            try {
                if ($null -ne $capture[0] -and -not $capture[0].Wait(1000)) {
                    $rescueRequired = $true
                    $cleanupErrors.Add($capture[2] + '_PIPE_COMPLETION_UNVERIFIED')
                }
                $capture[1].Flush()
            } catch { $cleanupErrors.Add($capture[2] + '_PRESERVATION:' + [string]$_.Exception.Message) }
            finally { Close-V3RuntimeDisposable $capture[1] ($capture[2] + '_STREAM_CLEANUP') $cleanupErrors }
        }
    }
    try { $after = Get-V3RuntimeGuestFacts; Assert-V3RuntimeGuestFacts $after; $postGuardPassed = $true }
    catch { $cleanupErrors.Add('GUEST_POST_GUARD:' + [string]$_.Exception.Message) }
    if ($ownedRunCreated) {
        try {
            $null = Assert-V3RuntimeLocalPath $ownerPath
            $recordedOwner = [IO.File]::ReadAllText($ownerPath) | ConvertFrom-Json
            if ($recordedOwner.RunNonce -cne $RunNonce -or $recordedOwner.ScopeDigest -cne $ScopeDigest -or
                $recordedOwner.ApprovalReference -cne $ApprovalReference) { throw 'OWNER_CHANGED' }
            if ($null -eq $primaryError -and $cleanupErrors.Count -eq 0 -and $exitCode -eq 3 -and $postGuardPassed) {
                $remaining = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
                    Where-Object { -not [string]::IsNullOrEmpty([string]$_.ExecutablePath) -and
                        [string]::Equals([string]$_.ExecutablePath, $exePath, [StringComparison]::OrdinalIgnoreCase) })
                if ($remaining.Count -ne 0) { throw 'SAME_IMAGE_PROCESSES_REMAIN' }
                $null = Assert-V3RuntimeLocalPath $exePath
                $null = Assert-V3RuntimeLocalPath $objPath
                if ((Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($exePath))) -cne $exeHash) { throw 'EXE_CHANGED' }
                if ((Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($objPath))) -cne $objHash) { throw 'OBJECT_CHANGED' }
                Remove-Item -LiteralPath $exePath -ErrorAction Stop
                Remove-Item -LiteralPath $objPath -ErrorAction Stop
                $artifactsRemoved = $true
            }
            if ($null -ne $after) { Write-V3RuntimeNewJson (Join-Path $evidenceDirectory 'guest-after.json') $after }
        } catch { $cleanupErrors.Add('OWNED_ARTIFACT_CLEANUP:' + [string]$_.Exception.Message) }
    }
    Close-V3RuntimeDisposable $candidate 'CANDIDATE_PROCESS_HANDLE_CLEANUP' $cleanupErrors
    Close-V3RuntimeDisposable $buildProcess 'BUILD_PROCESS_HANDLE_CLEANUP' $cleanupErrors
}

# Return bounded raw diagnostics while the Guest is still alive. A forced VM
# stop can make later filesystem-only evidence unavailable; this copy travels
# in the same result that HOST already saves before requesting containment.
$rawTextEvidence = Get-V3RuntimeRawTextEvidence $evidenceDirectory $RunNonce $ScopeDigest $ApprovalReference $ownedRunCreated
foreach ($record in $rawTextEvidence.Files) {
    $expected = ($record.Name.StartsWith('candidate.') -and $candidateStarted) -or
        ($record.Name.StartsWith('build.') -and $buildStarted)
    if ($record.State -cin @('Error','Truncated') -or ($expected -and $record.State -ceq 'Missing')) {
        $cleanupErrors.Add('RAW_TEXT_EVIDENCE:' + $record.Name + ':' + $record.State + ':' + [string]$record.Error)
    }
}

# The operation driver cannot independently certify the candidate's failed
# cleanup transcript. Preserve failure evidence and require HOST containment.
if ($candidateStarted -and ($exitCode -ne 3 -or $null -ne $primaryError -or $cleanupErrors.Count -ne 0)) {
    $rescueRequired = $true
}

$result = [pscustomobject]@{
    Schema = 'CNG_A750P0_V3_GUEST_OPERATION_RESULT_V1'
    RunNonce = $RunNonce; ScopeDigest = $ScopeDigest; ApprovalReference = $ApprovalReference
    ExitCode = $exitCode; TimedOut = $timedOut; BuildTimedOut = $buildTimedOut
    RescueRequired = $rescueRequired; ContainmentUnverified = $rescueRequired
    CandidateStarted = $candidateStarted; BuildStarted = $buildStarted
    PrimaryError = $primaryError; CleanupErrors = @($cleanupErrors.ToArray())
    RawTextEvidence = $rawTextEvidence
    EvidenceDirectory = $evidenceDirectory; ProcessId = $processId; CreationFileTime = $creationFileTime
    ExePath = $exePath; ExeSha256 = $exeHash; PostGuestGuardPassed = $postGuardPassed
    TemporaryExeAndObjectRemoved = $artifactsRemoved
    Disposition = Get-V3RuntimeExitDisposition $exitCode $timedOut
    ProductionAuthorized = $false; PidAttributionProved = $false; HardDeadlineProved = $false
}
if ($ownedRunCreated) {
    try { Write-V3RuntimeNewJson (Join-Path $evidenceDirectory 'guest-result.json') $result }
    catch {
        $cleanupErrors.Add('RESULT_PRESERVATION:' + [string]$_.Exception.Message)
        $result.CleanupErrors = @($cleanupErrors.ToArray())
    }
}
$result
