# A.7.50 - non-WFP-write source compilation and default dry-run ONLY.
# Prepared 2026-10-29 JST. NOT EXECUTED. Only after HOST verifies exact zero-NIC disposable VM.
# Do not run the older BUILD-AND-DRYRUN-VM-ONLY.ps1; it tries to compile the WFP writer object.
# This script NEVER sets CNG_ENABLE_LAB_APPLY, NEVER builds a WFP writer object,
# NEVER passes --lab-apply, and never changes a network/firewall/WFP setting.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
$physicalNics = @(Get-NetAdapter -Physical -ErrorAction Stop)
if ($cs.Manufacturer -cne 'Microsoft Corporation' -or $cs.Model -cne 'Virtual Machine' -or
    $env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or
    [string]$os.BuildNumber -ne '26300' -or $physicalNics.Count -ne 0) {
    throw 'A750_ABORT_NOT_EXACT_OFFLINE_GUEST'
}
Write-Host 'A750_GUEST_VM_IDENTITY_AND_ZERO_PHYSICAL_NIC_PASSED=True'
Write-Host 'A750_HOST_ZERO_HYPERV_NIC_VERIFICATION_REQUIRED_EXTERNALLY=True'

$sourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$wfpSrc = Join-Path $sourceDir 'CNG-WfpLab.cpp'
$probeSrc = Join-Path $sourceDir 'CNG-LabProbe.cpp'
$expectWfp = '144C57D9333EA2C119EAA193F8149FDD216132C4BC4DA0BFB66D052B54ABC8D6'
$expectProbe = '96597FD3DC16DDB04777DD41C620041134A99527FF0FE4C6E4E5CA1A6B80E135'

function Get-A750CanonicalSourceSHA256([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'A750_ABORT_SOURCE_MISSING' }
    $raw = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
    $normalized = $raw.Replace(([string][char]13 + [string][char]10), [string][char]10)
    $bytes = [Text.Encoding]::UTF8.GetBytes($normalized)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
}
$gotWfp = Get-A750CanonicalSourceSHA256 $wfpSrc
$gotProbe = Get-A750CanonicalSourceSHA256 $probeSrc
if ($gotWfp -cne $expectWfp -or $gotProbe -cne $expectProbe) {
    throw 'A750_ABORT_SOURCE_SHA256_NOT_PINNED'
}
Write-Host 'A750_PINNED_READONLY_SOURCES_VERIFIED=True'

$install = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
$devcmd = Join-Path $install 'Common7\Tools\VsDevCmd.bat'
$msvc = Join-Path $install 'VC\Tools\MSVC'
$inc = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
$lib = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0'
$clFound = @()
if (Test-Path -LiteralPath $msvc) {
    $clFound = @(Get-ChildItem -LiteralPath $msvc -Directory -ErrorAction Stop |
        ForEach-Object { Join-Path $_.FullName 'bin\Hostx64\x64\cl.exe' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
}
if (-not (Test-Path -LiteralPath $devcmd -PathType Leaf) -or
    -not (Test-Path -LiteralPath $inc -PathType Container) -or
    -not (Test-Path -LiteralPath $lib -PathType Container) -or
    $clFound.Count -ne 1) {
    throw 'A750_ABORT_MSVC_SDK_ENVIRONMENT'
}

$target = Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild'
if (Test-Path -LiteralPath $target) { throw 'A750_ABORT_BUILD_DIRECTORY_ALREADY_EXISTS' }
New-Item -ItemType Directory -Path $target -ErrorAction Stop | Out-Null
$wfpExe = Join-Path $target 'CNG-WfpLab-READONLY.exe'
$probeExe = Join-Path $target 'CNG-LabProbe.exe'
$importsLog = Join-Path $target 'CNG-WfpLab-IMPORTS.txt'
$cmd = Join-Path $target 'build-readonly.cmd'
$wfpObj = Join-Path $target 'CNG-WfpLab-READONLY.obj'
$probeObj = Join-Path $target 'CNG-LabProbe.obj'

# MSVC environment is initialized inside the isolated Guest cmd.exe process,
# never on the HOST. Clear the CL/_CL_ env variables so they cannot inject
# an opt-in WFP-write macro into the compiler command.
$commands = @(
    '@echo off',
    'setlocal',
    'set "CL="',
    'set "_CL_="',
    ('call "{0}" -arch=x64 -host_arch=x64 >nul' -f $devcmd),
    'if errorlevel 1 exit /b 70',
    ('cl /nologo /EHsc /std:c++17 /W4 /utf-8 /Fe:"{0}" /Fo:"{1}" "{2}"' -f $wfpExe, $wfpObj, $wfpSrc),
    'if errorlevel 1 exit /b 71',
    ('cl /nologo /EHsc /std:c++17 /W4 /utf-8 /Fe:"{0}" /Fo:"{1}" "{2}"' -f $probeExe, $probeObj, $probeSrc),
    'if errorlevel 1 exit /b 72',
    ('dumpbin /imports "{0}" > "{1}"' -f $wfpExe, $importsLog),
    'if errorlevel 1 exit /b 73',
    'exit /b 0'
)
[IO.File]::WriteAllLines($cmd, [string[]]$commands, [Text.Encoding]::ASCII)
Write-Host 'A750_READONLY_COMPILE_STARTED=True'
# Direct native invocation is synchronous and avoids the Start-Process -Wait
# process-tree wait anomaly observed during A.7.50 smoke in PowerShell Direct.
# This runs only the freshly staged, fixed-content Guest build-readonly.cmd.
& $env:ComSpec /D /C $cmd
$buildExit = $LASTEXITCODE
Write-Host ('A750_COMPILER_EXIT_CODE=' + $buildExit)
if ($buildExit -ne 0 -or -not (Test-Path -LiteralPath $wfpExe -PathType Leaf) -or
    -not (Test-Path -LiteralPath $probeExe -PathType Leaf) -or
    -not (Test-Path -LiteralPath $importsLog -PathType Leaf)) {
    throw 'A750_ABORT_READONLY_COMPILE_FAILED'
}
$imports = Get-Content -LiteralPath $importsLog -Raw -ErrorAction Stop
if ($imports -match '(?i)Fwpuclnt[.]dll|Fwpm(Engine|Filter|SubLayer|Transaction)') {
    throw 'A750_ABORT_UNEXPECTED_WFP_DLL_IMPORT'
}
Write-Host 'A750_NO_WFP_ENGINE_IMPORTS_IN_DEFAULT_BINARY=True'

# Only the default no-argument dry-run is executed; the optional WFP writer
# is compiled out by preprocessor guards. Probe --help does not send packets.
$dry = @(& $wfpExe)
$dryExit = $LASTEXITCODE
if ($dryExit -ne 0 -or
    -not (($dry -join [char]10) -match 'No WFP API writes performed[.]') -or
    -not (($dry -join [char]10) -match 'Build mode: READ_ONLY')) {
    throw 'A750_ABORT_DEFAULT_DRYRUN_UNEXPECTED'
}
$help = @(& $probeExe --help)
if ($LASTEXITCODE -ne 0 -or $help.Count -lt 1) { throw 'A750_ABORT_PROBE_HELP_FAILED' }
Write-Host 'A750_DEFAULT_DRYRUN_PASSED=True'
Write-Host 'A750_PROBE_HELP_ONLY_PASSED=True'
Write-Host ('A750_READONLY_EXE_SHA256=' + (Get-FileHash -LiteralPath $wfpExe -Algorithm SHA256).Hash)
Write-Host ('A750_PROBE_EXE_SHA256=' + (Get-FileHash -LiteralPath $probeExe -Algorithm SHA256).Hash)
if (@(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
    throw 'A750_ABORT_GUEST_NETWORK_CHANGED'
}
Write-Host 'A750_GUEST_ZERO_PHYSICAL_NIC_AFTER=True'
Write-Host 'A750_NO_WFP_WRITER_COMPILED_OR_EXECUTED=True'
Write-Host 'A750_NO_WFP_FILTER_OPERATION=True'
Write-Host 'A750_READONLY_BUILD_AND_DRYRUN_COMPLETE=True'
