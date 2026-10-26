# v3.1.4: Run ONLY in a NEW dedicated ISOLATED Windows VM, never the live remote host.
# Compiles local lab C++ executables and executes the harmless DEFAULT dry-run.
# Does not invoke --lab-apply, edit WFP, or connect to any network.
$ErrorActionPreference = 'Stop'
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
$identity = ('{0} {1}' -f $cs.Manufacturer, $cs.Model)
if ($identity -notmatch '(?i)virtual machine|vmware|virtualbox|qemu|kvm|parallels|bochs|xen') {
    throw 'VM_ONLY_ABORT: 不是可识别的虚拟机；未运行任何构建。'
}
Write-Host '===== CNG v3.1.4 isolated VM compile-only ====='
Write-Host 'VM identity recognized. This is NOT a proof of network isolation.'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$target = Join-Path ([IO.Path]::GetTempPath()) 'CNG-Lab'
$cl = Get-Command cl.exe -ErrorAction Stop
New-Item -ItemType Directory -Path $target -Force | Out-Null
$wfpExe = Join-Path $target 'CNG-WfpLab.exe'
$probeExe = Join-Path $target 'CNG-LabProbe.exe'
$apiObj = Join-Path $target 'CNG-WfpApi-CompileOnly.obj' 
# Remove any prior LAB binaries so old outputs cannot be mistaken for fresh builds.
Remove-Item -LiteralPath $wfpExe,$probeExe,$apiObj -ErrorAction SilentlyContinue
Push-Location -LiteralPath $target
try {
    Write-Host 'Compiling WFP LAB (not running it)...'
    & $cl.Source /nologo /EHsc /std:c++17 /W4 /utf-8 "/Fe:$wfpExe" (Join-Path $src 'CNG-WfpLab.cpp') Fwpuclnt.lib Rpcrt4.lib Advapi32.lib
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $wfpExe -PathType Leaf)) { throw 'WFP_COMPILE_FAILED' }
    Write-Host 'Compiling WFP API write path into a NON-EXECUTABLE object only...'
    & $cl.Source /nologo /EHsc /std:c++17 /W4 /utf-8 /DCNG_ENABLE_LAB_APPLY /c "/Fo:$apiObj" (Join-Path $src 'CNG-WfpLab.cpp')
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $apiObj -PathType Leaf)) { throw 'API_COMPILE_ONLY_FAILED' }
    Write-Host 'Compiling LOOPBACK-ONLY probe...' 
    & $cl.Source /nologo /EHsc /std:c++17 /W4 /utf-8 "/Fe:$probeExe" (Join-Path $src 'CNG-LabProbe.cpp') Ws2_32.lib
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $probeExe -PathType Leaf)) { throw 'PROBE_COMPILE_FAILED' }
}
finally { Pop-Location }
Write-Host '===== SAFE DRY RUN (NO WFP OPERATIONS) ====='
$dry = & $wfpExe
if ($LASTEXITCODE -ne 0 -or -not (($dry -join "`n") -match 'No WFP operation performed')) { throw 'DRY_RUN_FAILED' }
$dry | ForEach-Object { Write-Host $_ }
Write-Host '===== BUILD FILE SHA256 ====='
Get-FileHash -Algorithm SHA256 -LiteralPath $wfpExe,$probeExe,$apiObj |
    Select-Object @{N='File';E={[IO.Path]::GetFileName($_.Path)}},Hash |
    Format-Table -AutoSize
Write-Host '===== BUILD_AND_DRYRUN_COMPLETE ====='
Write-Host 'Read-only EXE and non-executable API object compile only. WFP interception was NOT tested.'
