# Pure synthetic review. Never grant the gate or invoke the runtime body.
# Extract function ASTs so no Guest/VM/adapter/compiler/candidate action occurs.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$driver = Join-Path $root 'wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
$tokens = $null; $errors = $null
$source = [IO.File]::ReadAllText($driver, [Text.Encoding]::UTF8)
$ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
if (@($errors).Count -ne 0) { throw 'V3_GUEST_DRIVER_PARSE_FAILED' }
$definitions = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $true))
if ($definitions.Count -ne 15) { throw 'V3_GUEST_DRIVER_FUNCTION_SET_CHANGED' }
foreach ($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }
$cases = 0
function Assert-V3Equal {
    param($Actual, $Expected)
    if ($Actual -cne $Expected) { throw ('V3_GUEST_SYNTHETIC_MISMATCH:' + [string]$Actual) }
}
function Assert-V3Reject {
    param([scriptblock]$Action, [string]$Expected)
    try { & $Action; throw 'V3_GUEST_SYNTHETIC_UNEXPECTED_ACCEPTANCE' }
    catch { if ([string]$_.Exception.Message -cne $Expected) { throw } }
    $script:cases++
}

# Even invalid/nonexistent paths cannot make the unauthorized body query OS state.
function Get-CimInstance { throw 'V3_GUEST_SYNTHETIC_UNEXPECTED_OS_QUERY' }
function Get-NetAdapter { throw 'V3_GUEST_SYNTHETIC_UNEXPECTED_OS_QUERY' }
Assert-V3Reject { & $driver -PackageRoot 'Z:\does-not-exist' -RunNonce 'invalid' } 'A750P0_V3_RUNTIME_NOT_GRANTED'

Assert-V3Equal (Get-V3RuntimeSha256 ([Text.Encoding]::ASCII.GetBytes('abc'))) 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
$cases++
$nonce = 'a' * 32; $digest = 'B' * 64
Assert-V3RuntimeArguments $nonce $digest 'approved-reference/2026-11-04' ('C' * 64)
$cases++
Assert-V3Reject { Assert-V3RuntimeArguments ('A' * 32) $digest 'ref' ('C' * 64) } 'V3_RUNTIME_ARGUMENTS_INVALID'
Assert-V3Reject { Assert-V3RuntimeArguments $nonce ('b' * 64) 'ref' ('C' * 64) } 'V3_RUNTIME_ARGUMENTS_INVALID'
Assert-V3Reject { Assert-V3RuntimeArguments $nonce $digest "ref`nforged" ('C' * 64) } 'V3_RUNTIME_ARGUMENTS_INVALID'
Assert-V3Reject { Assert-V3RuntimeArguments $nonce $digest 'ref' ('C' * 63) } 'V3_RUNTIME_ARGUMENTS_INVALID'

$candidate = Join-Path $root 'wfp_lab\CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp'
$original = [IO.File]::ReadAllBytes($candidate)
$copy = Remove-V3RuntimeBarrier $original
Assert-V3Equal ($original.Length - $copy.Length) 155
if ([Text.Encoding]::UTF8.GetString($copy).Contains('#error CNG_A750P0_WRITER_NOT_READY:')) { throw 'V3_GUEST_SYNTHETIC_BARRIER_RETAINED' }
Assert-V3Equal (Get-V3RuntimeSha256 ([IO.File]::ReadAllBytes($candidate))) (Get-V3RuntimeSha256 $original)
$cases++
$barrier = '#error CNG_A750P0_WRITER_NOT_READY: V3 integration is not writer-compiled, runtime-reviewed, or authorized; hard deadline and attribution remain unproved.' + "`n"
Assert-V3Reject { Remove-V3RuntimeBarrier ([Text.Encoding]::UTF8.GetBytes('none')) } 'V3_RUNTIME_EXACT_SINGLE_BARRIER_REQUIRED'
Assert-V3Reject { Remove-V3RuntimeBarrier ([Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($original) + $barrier)) } 'V3_RUNTIME_EXACT_SINGLE_BARRIER_REQUIRED'
Assert-V3Reject { Remove-V3RuntimeBarrier ([Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($original).Replace("#if defined(CNG_ENABLE_LAB_APPLY)`n" + $barrier, "#if 1`n" + $barrier))) } 'V3_RUNTIME_EXACT_SINGLE_BARRIER_REQUIRED'
Assert-V3Reject { Remove-V3RuntimeBarrier ([Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($original).Replace("`n", "`r`n"))) } 'V3_RUNTIME_EXACT_SINGLE_BARRIER_REQUIRED'

$facts = [pscustomobject]@{ Manufacturer='Microsoft Corporation'; Model='Virtual Machine'; ComputerName='DESKTOP-PKUS0NG'; Build='26300'; PhysicalNICs=0; IsAdministrator=$true; TimeZone='China Standard Time' }
Assert-V3RuntimeGuestFacts $facts
$cases++
foreach ($change in @(@('Manufacturer','Other'), @('Model','HOST'), @('ComputerName','CNG-WFP-Lab'), @('Build','26200'), @('PhysicalNICs',1), @('IsAdministrator',$false), @('TimeZone','UTC'))) {
    $invalid = $facts.PSObject.Copy()
    $invalid.PSObject.Properties[$change[0]].Value = $change[1]
    Assert-V3Reject { Assert-V3RuntimeGuestFacts $invalid } 'V3_RUNTIME_NOT_EXACT_OFFLINE_GUEST'
}

$oldVmValue = [Environment]::GetEnvironmentVariable('CNG_VM_LAB', 'Process')
$info = New-V3RuntimeStartInfo 'C:\fixed\CNG-A750P0-Candidate-V3.exe' 'C:\fixed'
if ($info.UseShellExecute -or -not $info.RedirectStandardInput -or -not $info.RedirectStandardOutput -or -not $info.RedirectStandardError) { throw 'V3_GUEST_SYNTHETIC_STREAM_CONFIGURATION' }
Assert-V3Equal $info.Arguments '--lab-apply'
Assert-V3Equal $info.EnvironmentVariables['CNG_VM_LAB'] 'I_ACKNOWLEDGE_ISOLATED_VM'
Assert-V3Equal ([Environment]::GetEnvironmentVariable('CNG_VM_LAB', 'Process')) $oldVmValue
$cases++
Assert-V3Equal (Get-V3RuntimeExitDisposition 3 $false) 'INCONCLUSIVE_BEHAVIOR_REQUIRES_EVIDENCE_REVIEW'
Assert-V3Equal (Get-V3RuntimeExitDisposition 2 $false) 'FAILED_OR_INCOMPLETE'
Assert-V3Equal (Get-V3RuntimeExitDisposition 0 $false) 'UNEXPECTED_EXIT_NOT_ACCEPTED'
Assert-V3Equal (Get-V3RuntimeExitDisposition $null $false) 'NOT_EXECUTED'
Assert-V3Equal (Get-V3RuntimeExitDisposition 3 $true) 'TIMEOUT_RECOVERY_UNVERIFIED'
$cases += 5

function Set-V3U16 { param([byte[]]$Bytes,[int]$Offset,[uint16]$Value); [BitConverter]::GetBytes($Value).CopyTo($Bytes,$Offset) }
function Set-V3U32 { param([byte[]]$Bytes,[int]$Offset,[uint32]$Value); [BitConverter]::GetBytes($Value).CopyTo($Bytes,$Offset) }
$pe = New-Object byte[] 1024
$pe[0] = 77; $pe[1] = 90
Set-V3U32 $pe 60 128
Set-V3U32 $pe 128 17744
Set-V3U16 $pe 132 34404
Set-V3U16 $pe 134 1
Set-V3U16 $pe 148 240
Set-V3U16 $pe 150 2
Set-V3U16 $pe 152 523
Set-V3U32 $pe 168 4096
Set-V3U16 $pe 220 3
Set-V3U16 $pe 222 320
Set-V3U32 $pe 400 512
Set-V3U32 $pe 404 4096
Set-V3U32 $pe 408 512
Set-V3U32 $pe 428 536870912
Assert-V3RuntimePe $pe
$cases++
$invalid = [byte[]]$pe.Clone(); $invalid[0] = 0
Assert-V3Reject { Assert-V3RuntimePe $invalid } 'V3_RUNTIME_PE_DOS_HEADER'
$invalid = [byte[]]$pe.Clone(); Set-V3U16 $invalid 132 332
Assert-V3Reject { Assert-V3RuntimePe $invalid } 'V3_RUNTIME_PE_AMD64_HEADER'
$invalid = [byte[]]$pe.Clone(); Set-V3U16 $invalid 222 256
Assert-V3Reject { Assert-V3RuntimePe $invalid } 'V3_RUNTIME_PE_FORMAT_OR_MITIGATIONS'
$invalid = [byte[]]$pe.Clone(); Set-V3U32 $invalid 168 0
Assert-V3Reject { Assert-V3RuntimePe $invalid } 'V3_RUNTIME_PE_ENTRY_NOT_EXECUTABLE'

$requiredNames = @('FwpmEngineOpen0','FwpmEngineClose0','FwpmFilterAdd0','FwpmProviderAdd0','FwpmSubLayerAdd0',
    'FwpmTransactionCommit0','FwpmNetEventEnum2','CreateProcessW','CreateJobObjectW','UpdateProcThreadAttribute',
    'QueryInformationJobObject','WSASocketW','GetExtendedTcpTable','GetExtendedUdpTable')
$imports = "Dump of file C:\fixed\CNG-A750P0-Candidate-V3.exe`nSection contains the following imports:`n    KERNEL32.dll`n" + (($requiredNames | ForEach-Object { '       100 ' + $_ }) -join "`n") + "`n    WS2_32.dll`n       Ordinal 115`n"
$exports = "Dump of file C:\Windows\System32\ws2_32.dll`nFile Type: DLL`nSection contains the following exports for WS2_32.dll`n    ordinal hint RVA      name`n        115  01  00001000 WSAStartup`n"
Assert-V3RuntimeImports $imports $exports
$cases++
Assert-V3Reject { Assert-V3RuntimeImports $imports.Replace('Ordinal 115','Ordinal 116') $exports } 'V3_RUNTIME_UNRESOLVED_ORDINAL_IMPORT'
Assert-V3Reject { Assert-V3RuntimeImports $imports.Replace('WS2_32.dll','ADVAPI32.dll') $exports } 'V3_RUNTIME_UNRESOLVED_ORDINAL_IMPORT'
Assert-V3Reject { Assert-V3RuntimeImports ($imports + "    winhttp.dll`n") $exports } 'V3_RUNTIME_UNEXPECTED_IMPORT_DLL'
Assert-V3Reject { Assert-V3RuntimeImports ($imports + "       200 FwpmEngineSetOption0`n") $exports } 'V3_RUNTIME_FORBIDDEN_IMPORT:FwpmEngineSetOption0'
Assert-V3Reject { Assert-V3RuntimeImports $imports.Replace('FwpmFilterAdd0','MissingFilter') $exports } 'V3_RUNTIME_REQUIRED_IMPORT_MISSING:FwpmFilterAdd0'
Assert-V3Reject { Assert-V3RuntimeImports $imports ($exports + "        115  02  00002000 OtherName`n") } 'V3_RUNTIME_UNRESOLVED_ORDINAL_IMPORT'
Assert-V3Reject { Assert-V3RuntimeImports $imports ($exports + "        115  01  00001000 WSAStartup`n") } 'V3_RUNTIME_DUPLICATE_EXPORT'
Assert-V3Reject { Assert-V3RuntimeImports $imports.Replace('Candidate-V3.exe','Other.exe') $exports } 'V3_RUNTIME_IMPORT_EXPORT_DUMP_SHAPE'

# Read only fresh, test-owned text fixtures through the exact production helper.
# These fixtures contain arbitrary bytes; no executable or runtime body runs.
$rawCases = 0
$rawNonce = 'd' * 32
$rawDigest = 'E' * 64
$rawReference = 'INERT_TEXT_CAPTURE_TEST'
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('CNG-inline-text-test-' + [guid]::NewGuid().ToString('N'))
$testRun = Join-Path $testRoot ('CNG-A750P0-V3-Run-' + $rawNonce)
$junctionPath = $null
[IO.Directory]::CreateDirectory($testRun) | Out-Null
function Reset-V3RawFixtures {
    $owner = [pscustomobject]@{ RunNonce=$rawNonce;ScopeDigest=$rawDigest;ApprovalReference=$rawReference }
    [IO.File]::WriteAllText((Join-Path $testRun 'owner.json'),($owner | ConvertTo-Json -Compress))
    foreach ($name in @('candidate.stdout.txt','candidate.stderr.txt','build.stdout.txt','build.stderr.txt')) {
        $target = Join-Path $testRun $name
        if ([IO.Directory]::Exists($target)) { [IO.Directory]::Delete($target) }
        [IO.File]::WriteAllBytes($target,[byte[]]@(0,255,128,10,13,65,0))
    }
}
function Get-V3RawFixtureResult {
    Get-V3RuntimeRawTextEvidence $testRun $rawNonce $rawDigest $rawReference $true
}
function Assert-V3RawErrorShape {
    param($Record)
    if ($Record.State -cne 'Error' -or $Record.CapturedBytes -ne 0 -or
        $null -ne $Record.CapturedSha256 -or $null -ne $Record.ContentBase64 -or
        $Record.Truncated -ne $false -or [string]::IsNullOrEmpty($Record.Error) -or $Record.Error.Length -gt 512) {
        throw 'V3_RAW_EVIDENCE_ERROR_SHAPE'
    }
}
try {
    $unobserved = Get-V3RuntimeRawTextEvidence '\\uncontacted-server\must-not-access' $rawNonce $rawDigest $rawReference $false
    if ($unobserved.Complete -or $unobserved.TotalCapturedBytes -ne 0 -or $unobserved.Files.Count -ne 4 -or
        @($unobserved.Files | Where-Object { $_.State -cne 'NotObserved' -or $null -ne $_.ObservedBytes -or
            $_.CapturedBytes -ne 0 -or $null -ne $_.CapturedSha256 -or $null -ne $_.ContentBase64 -or
            $_.Truncated -or $null -ne $_.Error }).Count -ne 0) { throw 'V3_RAW_EVIDENCE_NOT_OBSERVED_IO_OR_SHAPE' }
    $rawCases++

    Reset-V3RawFixtures
    [IO.File]::WriteAllBytes((Join-Path $testRun 'unrelated.exe'),[byte[]]@(1,2,3))
    $captured = Get-V3RawFixtureResult
    Assert-V3Equal $captured.Schema 'CNG_A750P0_V3_INLINE_TEXT_EVIDENCE_V1'
    Assert-V3Equal $captured.RunNonce $rawNonce
    Assert-V3Equal $captured.ScopeDigest $rawDigest
    Assert-V3Equal $captured.PerFileLimitBytes 262144
    Assert-V3Equal $captured.TotalLimitBytes 1048576
    Assert-V3Equal $captured.TotalCapturedBytes 28
    if (-not $captured.Complete -or $captured.Files.Count -ne 4 -or
        ($captured.Files.Name -join ',') -cne 'candidate.stdout.txt,candidate.stderr.txt,build.stdout.txt,build.stderr.txt') {
        throw 'V3_RAW_EVIDENCE_FIXED_SET_OR_COMPLETE'
    }
    foreach ($record in $captured.Files) {
        $bytes = [Convert]::FromBase64String($record.ContentBase64)
        if ($record.State -cne 'Captured' -or $record.Truncated -or $null -ne $record.Error -or
            $record.ObservedBytes -ne 7 -or $record.CapturedBytes -ne 7 -or
            [Convert]::ToBase64String($bytes) -cne [Convert]::ToBase64String([byte[]]@(0,255,128,10,13,65,0)) -or
            $record.CapturedSha256 -cne (Get-V3RuntimeSha256 $bytes)) { throw 'V3_RAW_EVIDENCE_BINARY_ROUNDTRIP' }
    }
    $rawCases++

    [IO.File]::WriteAllBytes((Join-Path $testRun 'candidate.stderr.txt'),[byte[]]@())
    $captured = Get-V3RawFixtureResult
    $empty = $captured.Files[1]
    if (-not $captured.Complete -or $empty.State -cne 'Captured' -or $empty.CapturedBytes -ne 0 -or
        $empty.ObservedBytes -ne 0 -or $empty.ContentBase64 -cne '' -or
        $empty.CapturedSha256 -cne 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855') {
        throw 'V3_RAW_EVIDENCE_EMPTY_FILE_IS_OBSERVED'
    }
    $rawCases++

    [IO.File]::Delete((Join-Path $testRun 'candidate.stderr.txt'))
    $captured = Get-V3RawFixtureResult
    $missing = $captured.Files[1]
    if ($captured.Complete -or $missing.State -cne 'Missing' -or $null -ne $missing.ObservedBytes -or
        $missing.CapturedBytes -ne 0 -or $null -ne $missing.CapturedSha256 -or
        $null -ne $missing.ContentBase64 -or $missing.Truncated -or $null -ne $missing.Error) {
        throw 'V3_RAW_EVIDENCE_MISSING_NOT_EMPTY'
    }
    $rawCases++

    Reset-V3RawFixtures
    $large = New-Object byte[] 262181
    for ($i=0; $i -lt $large.Length; $i++) { $large[$i]=[byte]($i % 251) }
    [IO.File]::WriteAllBytes((Join-Path $testRun 'candidate.stdout.txt'),$large)
    $captured = Get-V3RawFixtureResult
    $prefix = $captured.Files[0]
    $expectedPrefix = New-Object byte[] 262144
    [Array]::Copy($large,$expectedPrefix,$expectedPrefix.Length)
    if ($captured.Complete -or $prefix.State -cne 'Truncated' -or -not $prefix.Truncated -or
        $prefix.ObservedBytes -ne $large.Length -or $prefix.CapturedBytes -ne 262144 -or $null -ne $prefix.Error -or
        $prefix.CapturedSha256 -cne (Get-V3RuntimeSha256 $expectedPrefix) -or
        $prefix.ContentBase64 -cne [Convert]::ToBase64String($expectedPrefix)) { throw 'V3_RAW_EVIDENCE_PREFIX_BOUND_OR_HASH' }
    $rawCases++

    foreach ($name in @('candidate.stdout.txt','candidate.stderr.txt','build.stdout.txt','build.stderr.txt')) {
        [IO.File]::WriteAllBytes((Join-Path $testRun $name),$large)
    }
    $captured = Get-V3RawFixtureResult
    if ($captured.TotalCapturedBytes -ne 1048576 -or $captured.Complete -or
        @($captured.Files | Where-Object { $_.State -cne 'Truncated' -or $_.CapturedBytes -ne 262144 }).Count -ne 0) {
        throw 'V3_RAW_EVIDENCE_TOTAL_BOUND'
    }
    $rawCases++

    Reset-V3RawFixtures
    $wrongOwner = [pscustomobject]@{ RunNonce=('f' * 32);ScopeDigest=$rawDigest;ApprovalReference=$rawReference }
    [IO.File]::WriteAllText((Join-Path $testRun 'owner.json'),($wrongOwner | ConvertTo-Json -Compress))
    $captured = Get-V3RawFixtureResult
    foreach ($record in $captured.Files) {
        Assert-V3RawErrorShape $record
        Assert-V3Equal $record.Error 'V3_RUNTIME_RAW_EVIDENCE_OWNER_BINDING'
    }
    if ($captured.Complete -or $captured.TotalCapturedBytes -ne 0) { throw 'V3_RAW_EVIDENCE_OWNER_FALSE_SUCCESS' }
    $rawCases++

    [IO.File]::Delete((Join-Path $testRun 'owner.json'))
    $captured = Get-V3RawFixtureResult
    foreach ($record in $captured.Files) { Assert-V3RawErrorShape $record }
    $rawCases++

    Reset-V3RawFixtures
    [IO.File]::WriteAllText((Join-Path $testRun 'owner.json'),(' ' * 4097))
    $captured = Get-V3RawFixtureResult
    foreach ($record in $captured.Files) {
        Assert-V3RawErrorShape $record
        Assert-V3Equal $record.Error 'V3_RUNTIME_RAW_EVIDENCE_OWNER_SIZE'
    }
    $rawCases++

    Reset-V3RawFixtures
    [IO.File]::Delete((Join-Path $testRun 'candidate.stderr.txt'))
    [IO.Directory]::CreateDirectory((Join-Path $testRun 'candidate.stderr.txt')) | Out-Null
    $captured = Get-V3RawFixtureResult
    Assert-V3RawErrorShape $captured.Files[1]
    Assert-V3Equal $captured.Files[1].Error 'V3_RUNTIME_RAW_EVIDENCE_NOT_FILE'
    if ($captured.Complete -or $captured.Files[0].State -cne 'Captured' -or $captured.TotalCapturedBytes -ne 21) {
        throw 'V3_RAW_EVIDENCE_INDEPENDENT_FILE_FAILURE'
    }
    $rawCases++

    Reset-V3RawFixtures
    $locked = [IO.File]::Open((Join-Path $testRun 'candidate.stdout.txt'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try { $captured = Get-V3RawFixtureResult } finally { $locked.Dispose() }
    Assert-V3RawErrorShape $captured.Files[0]
    if ($captured.Files[1].State -cne 'Captured' -or $captured.TotalCapturedBytes -ne 21) {
        throw 'V3_RAW_EVIDENCE_LOCK_FAILURE_LOST_OTHER_FILES'
    }
    $rawCases++

    foreach ($invalid in @('\\uncontacted-server\must-not-access',($testRun + '\..\' + [IO.Path]::GetFileName($testRun)),$testRoot)) {
        $captured = Get-V3RuntimeRawTextEvidence $invalid $rawNonce $rawDigest $rawReference $true
        foreach ($record in $captured.Files) { Assert-V3RawErrorShape $record }
        if ($captured.Complete -or $captured.TotalCapturedBytes -ne 0) { throw 'V3_RAW_EVIDENCE_PATH_FALSE_SUCCESS' }
        $rawCases++
    }

    Reset-V3RawFixtures
    $captured = & {
        # Simulate a late hashing failure after bytes were read. The result must
        # discard partial payload fields and bound the independently kept error.
        function Get-V3RuntimeSha256 { param([byte[]]$Bytes); throw ('INERT_HASH_FAILURE_' + ('x' * 2000)) }
        Get-V3RawFixtureResult
    }
    foreach ($record in $captured.Files) {
        Assert-V3RawErrorShape $record
        if ($record.ObservedBytes -ne 7 -or $record.Error.Length -ne 512 -or
            -not $record.Error.EndsWith('...[truncated]')) { throw 'V3_RAW_EVIDENCE_PARTIAL_FAILURE_OR_ERROR_BOUND' }
    }
    if ($captured.Complete -or $captured.TotalCapturedBytes -ne 0) { throw 'V3_RAW_EVIDENCE_FAILED_BYTES_COUNTED' }
    $rawCases++

    $junctionParent = Join-Path $testRoot 'junction-parent'
    [IO.Directory]::CreateDirectory($junctionParent) | Out-Null
    $junctionPath = Join-Path $junctionParent ([IO.Path]::GetFileName($testRun))
    New-Item -ItemType Junction -Path $junctionPath -Target $testRun -ErrorAction Stop | Out-Null
    $captured = Get-V3RuntimeRawTextEvidence $junctionPath $rawNonce $rawDigest $rawReference $true
    foreach ($record in $captured.Files) {
        Assert-V3RawErrorShape $record
        Assert-V3Equal $record.Error 'V3_RUNTIME_REPARSE_PATH_REJECTED'
    }
    $rawCases++
} finally {
    # Delete the junction itself first, never recursively traverse its target.
    if ($null -ne $junctionPath -and [IO.Directory]::Exists($junctionPath)) { [IO.Directory]::Delete($junctionPath) }
    if ([IO.Directory]::Exists($testRoot)) { [IO.Directory]::Delete($testRoot,$true) }
}
# Disposal failures in the outer finally must not bypass result construction.
$cleanupCases=0
$cleanup=New-Object 'Collections.Generic.List[string]'
$primary='EXISTING_PRIMARY_FAILURE'
Close-V3RuntimeDisposable $null 'NULL_RESOURCE' $cleanup
if ($cleanup.Count -ne 0) { throw 'V3_DISPOSAL_NULL_RESOURCE_FAILED' }
$cleanupCases++
$resource=[pscustomobject]@{Calls=0}
$resource | Add-Member ScriptMethod Dispose { $this.Calls++; throw ('INERT_DISPOSAL_FAILURE_' + ('x' * 2000)) }
foreach ($label in @('CANDIDATE_PIN_CLEANUP','CANDIDATE_STDOUT_STREAM_CLEANUP',
    'CANDIDATE_PROCESS_HANDLE_CLEANUP','BUILD_PROCESS_HANDLE_CLEANUP')) {
    Close-V3RuntimeDisposable $resource $label $cleanup
    if ($cleanup[-1] -notlike ($label + ':*INERT_DISPOSAL_FAILURE_*') -or
        $cleanup[-1].Length -gt ($label.Length + 513) -or
        -not $cleanup[-1].EndsWith('...[truncated]') -or $primary -cne 'EXISTING_PRIMARY_FAILURE') {
        throw 'V3_DISPOSAL_FAILURE_REPLACED_PRIMARY_OR_UNBOUNDED'
    }
    $cleanupCases++
}
if ($resource.Calls -ne 4 -or $cleanup.Count -ne 4) { throw 'V3_DISPOSAL_FAILURE_INTERRUPTED_LATER_CLEANUP' }
$capturePosition=$source.IndexOf('$rawTextEvidence = Get-V3RuntimeRawTextEvidence')
foreach ($marker in @("Close-V3RuntimeDisposable `$candidatePin 'CANDIDATE_PIN_CLEANUP'",
    'Close-V3RuntimeDisposable $capture[1]',
    "Close-V3RuntimeDisposable `$candidate 'CANDIDATE_PROCESS_HANDLE_CLEANUP'",
    "Close-V3RuntimeDisposable `$buildProcess 'BUILD_PROCESS_HANDLE_CLEANUP'")) {
    $position=$source.IndexOf($marker)
    if ($position -lt 0 -or $position -gt $capturePosition) { throw 'V3_DISPOSAL_BEFORE_RAW_CAPTURE_GUARD_MISSING' }
}
$cleanupCases++
Write-Host ('A750P0_V3_GUEST_DISPOSAL_FAILURE_CASES=' + $cleanupCases)

Write-Host ('A750P0_V3_GUEST_RAW_TEXT_PURE_CASES=' + $rawCases)

Write-Host ('A750P0_V3_GUEST_PURE_CASES=' + $cases)
Write-Host 'A750P0_V3_GUEST_RUNTIME_NOT_EXECUTED=True'
Write-Host 'A750P0_V3_GUEST_DRIVER_PURE_REVIEW_PASSED=True'
