# A.7.50I2 — read-only final postcheck for the already-run A.7.50I.
# DOES NOT compile, invoke the WFP enumerator, or modify any WFP/VM settings.
# Prepared for HOST administrator PowerShell 5.1 and PowerShell Direct to Guest.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Hyper-V -ErrorAction Stop
$vmId = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$expectedDisk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$baselineId = 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$oldCheckpointId = 'ab477f2d-9128-49e1-925b-4986a78e5d5b'
$sourceHash = '1167E295A2731DDA7FF7419148571B94E6E2F249511829161F26EE8785ABB57B'
$exeHash = '2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE'

function Assert-A750I2HostIsolation {
    $v=Get-VM -Id $vmId -ErrorAction Stop
    $d=@(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dvd=@(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $checkpoints=@(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $original=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $originalCp=@(Get-VMSnapshot -VM $original -ErrorAction Stop)
    $originalConnected=@(Get-VMNetworkAdapter -VM $original -ErrorAction Stop |
        Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_.SwitchName)})
    if ($v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
        [string]$v.State -ne 'Running' -or
        @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop).Count -ne 0 -or
        $d.Count -ne 1 -or
        -not [string]::Equals([string]$d[0].Path,$expectedDisk,[StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $expectedDisk -PathType Leaf) -or
        $dvd.Count -ne 1 -or
        -not [string]::IsNullOrWhiteSpace([string]$dvd[0].Path) -or
        $checkpoints.Count -ne 1 -or
        [string]$checkpoints[0].Id -ne $baselineId -or
        $checkpoints[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
        [string]$original.State -ne 'Off' -or
        $originalCp.Count -ne 1 -or [string]$originalCp[0].Id -ne $oldCheckpointId -or
        $originalConnected.Count -ne 0) {
        throw 'A750I2_ABORT_HOST_ISOLATION'
    }
}
Assert-A750I2HostIsolation
Write-Host 'A750I2_HOST_INITIAL_GUARD_PASSED=True'

$cred=Get-Credential -Message 'Disposable offline Guest local credentials for READ-ONLY postcheck'
$session=$null
try {
    $session=New-PSSession -VMId $vmId -Credential $cred -ErrorAction Stop
    $objects=@(Invoke-Command -Session $session -ArgumentList $sourceHash,$exeHash -ErrorAction Stop -ScriptBlock {
        param([string]$expectedSource,[string]$expectedExe)
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $guestStage=Join-Path $env:LOCALAPPDATA 'CNG-A750I-WFP-ReadOnly'
        $source=Join-Path $guestStage 'A750I-WFP-ALE-READONLY-INVENTORY.cpp'
        $exe=Join-Path $guestStage 'A750I-WFP-READONLY.exe'
        $obj=Join-Path $guestStage 'A750I-WFP-READONLY.obj'
        $imports=Join-Path $guestStage 'imports.txt'
        $batch=Join-Path $guestStage 'build-readonly.cmd'
        if($cs.Name -cne 'DESKTOP-PKUS0NG' -or
            $cs.Manufacturer -cne 'Microsoft Corporation' -or
            $cs.Model -cne 'Virtual Machine' -or
            [string]$os.BuildNumber -ne '26300' -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
            -not (Test-Path -LiteralPath $source -PathType Leaf) -or
            -not (Test-Path -LiteralPath $exe -PathType Leaf) -or
            -not (Test-Path -LiteralPath $obj -PathType Leaf) -or
            -not (Test-Path -LiteralPath $imports -PathType Leaf) -or
            -not (Test-Path -LiteralPath $batch -PathType Leaf)){
            throw 'A750I2_ABORT_GUEST_IDENTITY_OR_ARTIFACTS'
        }
        $sourceNow=(Get-FileHash -LiteralPath $source -Algorithm SHA256 -ErrorAction Stop).Hash
        $exeNow=(Get-FileHash -LiteralPath $exe -Algorithm SHA256 -ErrorAction Stop).Hash
        if($sourceNow -cne $expectedSource -or $exeNow -cne $expectedExe){
            throw 'A750I2_ABORT_GUEST_SOURCE_OR_EXE_HASH'
        }
        $symbols=@([regex]::Matches(
            [IO.File]::ReadAllText($imports), '\bFwpm[A-Za-z0-9_]+\b') |
            ForEach-Object {$_.Value} | Sort-Object -Unique)
        $allowed=@('FwpmEngineOpen0','FwpmEngineClose0','FwpmFilterCreateEnumHandle0',
            'FwpmFilterEnum0','FwpmFilterDestroyEnumHandle0','FwpmFreeMemory0')
        if($symbols.Count -ne 6 -or
           @($symbols | Where-Object {$allowed -notcontains $_}).Count -ne 0 -or
           @($allowed | Where-Object {$symbols -notcontains $_}).Count -ne 0){
            throw 'A750I2_ABORT_UNEXPECTED_WFP_IMPORTS'
        }
        $batchText=[IO.File]::ReadAllText($batch)
        if($batchText -match '(?i)CNG_ENABLE_LAB_APPLY|CNG_ACK_LAB_BUILD|--lab-apply|FwpmFilterAdd|FwpmSubLayerAdd'){
            throw 'A750I2_ABORT_UNEXPECTED_COMPILE_FLAGS_OR_WRITER'
        }
        $running=@(Get-CimInstance Win32_Process -Filter "Name='A750I-WFP-READONLY.exe'" -ErrorAction Stop)
        if($running.Count -ne 0 -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
            throw 'A750I2_ABORT_GUEST_ENUM_PROCESS_STILL_RUNNING_OR_NIC'
        }
        [pscustomobject]@{
            GuestBuild=$os.BuildNumber
            GuestComputerName=$cs.Name
            SourceSHA256=$sourceNow
            ReadOnlyExeSHA256=$exeNow
            ReadOnlyExecutableBytes=(Get-Item -LiteralPath $exe -ErrorAction Stop).Length
            ExactlySixAllowedWfpImports=$true
            WriterBuildFlagsAbsent=$true
            EnumeratingProcessCount=0
            GuestPhysicalNICs=0
            AlreadyExecutedReadOnlyInventoryWasNotRerun=$true
        }
    })
    $summary=@($objects | Where-Object {
        $null -ne $_ -and
        $null -ne $_.PSObject.Properties['ReadOnlyExeSHA256'] -and
        $null -ne $_.PSObject.Properties['ExactlySixAllowedWfpImports']
    })
    if($summary.Count -ne 1){throw 'A750I2_ABORT_STRUCTURED_GUEST_RESULT_COUNT'}
    $r=$summary[0]
    Write-Host 'A750I2_GUEST_EXISTING_ARTIFACTS_READBACK_BEGIN'
    $r | ConvertTo-Json -Depth 4
    Write-Host 'A750I2_GUEST_EXISTING_ARTIFACTS_READBACK_END'
    if($r.SourceSHA256 -cne $sourceHash -or $r.ReadOnlyExeSHA256 -cne $exeHash -or
       -not $r.ExactlySixAllowedWfpImports -or -not $r.WriterBuildFlagsAbsent -or
       $r.GuestPhysicalNICs -ne 0 -or
       -not $r.AlreadyExecutedReadOnlyInventoryWasNotRerun){
        throw 'A750I2_ABORT_FINAL_GUEST_READBACK'
    }
    Assert-A750I2HostIsolation
    Write-Host 'A750I2_FINAL_HOST_AND_GUEST_ISOLATION_VERIFIED=True'
    Write-Host 'A750I2_EXISTING_READONLY_BUILD_ARTIFACTS_VERIFIED=True'
    Write-Host 'A750I2_ENUMERATOR_NOT_REEXECUTED=True'
    Write-Host 'A750I2_WFP_FILTERS_NOT_MODIFIED_BY_THIS_POSTCHECK=True'
    Write-Host 'A750I2_WFP_WRITER_NOT_RUN=True'
    Write-Host 'A750I2_PRODUCTION_NO_GO=True'
}
finally {
    if($null -ne $session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}
}
