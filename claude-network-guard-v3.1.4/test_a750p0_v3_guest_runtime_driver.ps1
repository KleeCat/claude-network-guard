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
if ($definitions.Count -ne 13) { throw 'V3_GUEST_DRIVER_FUNCTION_SET_CHANGED' }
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

Write-Host ('A750P0_V3_GUEST_PURE_CASES=' + $cases)
Write-Host 'A750P0_V3_GUEST_RUNTIME_NOT_EXECUTED=True'
Write-Host 'A750P0_V3_GUEST_DRIVER_PURE_REVIEW_PASSED=True'
