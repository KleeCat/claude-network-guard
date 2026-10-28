# A7.33 - Prepare ONE new disposable, entirely OFFLINE Hyper-V VM on the
# user's own Windows host. Never executed in CI or by ChatGPT.
# Without -Create this is read-only preflight. -Create requires an elevated
# human-run console and a separate interactive ShouldProcess confirmation.
# Scope: ONLY a previously nonexistent named VM and its new private VHDX.
# Does not install Windows, boot a VM, create/connect a switch, run WFP,
# change HOST networking, touch Claude/Clash/WSL, or modify the old lab VM.
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch] $Create,
    [string] $StorageRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$NewVMName = 'CNG-A7-Disposable-Offline-20261028'
$OldVMName = 'CNG-WFP-Lab'
$OldSnapshotName = 'Before-WFP-Lab'
$MemoryBytes = 4GB
$DiskBytes = 64GB
$MinimumFreeBytes = 80GB
$MinimumHostRAMBytes = 8GB

function Fail([string] $Reason) {
    throw ('A733_ABORT_' + $Reason)
}
function CheckOldLab([guid] $ExpectedVMId, [guid] $ExpectedSnapshotId) {
    $lab = Get-VM -Name $OldVMName -ErrorAction Stop
    if ($lab.Id -ne $ExpectedVMId) {
        Fail 'OLD_VM_ID_CHANGED'
    }
    if ([string] $lab.State -ne 'Off') {
        Fail 'OLD_LAB_MUST_REMAIN_OFF'
    }
    $connected = @(Get-VMNetworkAdapter -VMName $OldVMName -ErrorAction Stop |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string] $_.SwitchName) })
    if ($connected.Count -ne 0) {
        Fail 'OLD_LAB_MUST_HAVE_NO_CONNECTED_VSWITCH'
    }
    $snap = @(Get-VMSnapshot -VMName $OldVMName -ErrorAction Stop |
        Where-Object { $_.Name -ceq $OldSnapshotName })
    if ($snap.Count -ne 1 -or $snap[0].Id -ne $ExpectedSnapshotId) {
        Fail 'OLD_LAB_CHECKPOINT_NOT_UNCHANGED'
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'ADMINISTRATOR_CONSOLE_REQUIRED'
}
Import-Module Hyper-V -ErrorAction Stop

$old = Get-VM -Name $OldVMName -ErrorAction Stop
$snaps = @(Get-VMSnapshot -VMName $OldVMName -ErrorAction Stop |
    Where-Object { $_.Name -ceq $OldSnapshotName })
if ($snaps.Count -ne 1) {
    Fail 'OLD_LAB_CHECKPOINT_NOT_EXACTLY_ONE'
}
$oldId = [guid] $old.Id
$oldSnapshotId = [guid] $snaps[0].Id
CheckOldLab -ExpectedVMId $oldId -ExpectedSnapshotId $oldSnapshotId

$existing = Get-VM -Name $NewVMName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    Fail 'NEW_VM_NAME_ALREADY_EXISTS_NO_OVERWRITE'
}

$vmHostInfo = Get-VMHost -ErrorAction Stop
$basePath = if ([string]::IsNullOrWhiteSpace($StorageRoot)) {
    [string] $vmHostInfo.VirtualMachinePath
} else {
    $StorageRoot
}
if ([string]::IsNullOrWhiteSpace($basePath) -or
    -not [System.IO.Path]::IsPathRooted($basePath) -or
    $basePath.StartsWith('\\')) {
    Fail 'STORAGE_ROOT_MUST_BE_LOCAL_ABSOLUTE'
}
$basePath = [System.IO.Path]::GetFullPath($basePath)
if (-not (Test-Path -LiteralPath $basePath -PathType Container)) {
    Fail 'STORAGE_ROOT_DIRECTORY_MUST_ALREADY_EXIST'
}
$driveRoot = [System.IO.Path]::GetPathRoot($basePath)
if ($driveRoot -notmatch '^[A-Za-z]:\\$') {
    Fail 'STORAGE_ROOT_MUST_USE_LOCAL_DRIVE_LETTER'
}
$driveId = $driveRoot.Substring(0, 2)
$volume = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$driveId'" -ErrorAction Stop
if ($null -eq $volume -or $volume.DriveType -ne 3) {
    Fail 'STORAGE_DRIVE_MUST_BE_LOCAL_FIXED_DISK'
}
if ([UInt64] $volume.FreeSpace -lt [UInt64] $MinimumFreeBytes) {
    Fail 'INSUFFICIENT_DISK_FREE_SPACE_FOR_64GB_DYNAMIC_VHDX'
}
$computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
if ([UInt64] $computer.TotalPhysicalMemory -lt [UInt64] $MinimumHostRAMBytes) {
    Fail 'INSUFFICIENT_PHYSICAL_HOST_RAM_FOR_4GB_GUEST'
}

$newRoot = Join-Path $basePath $NewVMName
$newDiskDir = Join-Path $newRoot 'Disk'
$newDiskPath = Join-Path $newDiskDir ($NewVMName + '.vhdx')
if ((Test-Path -LiteralPath $newRoot) -or
    (Test-Path -LiteralPath $newDiskPath)) {
    Fail 'TARGET_FOLDER_OR_VHDX_EXISTS_NO_OVERWRITE'
}
$oldDisks = @(Get-VMHardDiskDrive -VMName $OldVMName -ErrorAction Stop)
foreach ($disk in $oldDisks) {
    if ([string]::Equals([string] $disk.Path, $newDiskPath,
                        [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail 'TARGET_DISK_IS_REFERENCED_BY_OLD_LAB'
    }
}

Write-Host ('A733_PROPOSED_NEW_VM=' + $NewVMName)
Write-Host ('A733_PROPOSED_DISK=' + $newDiskPath)
Write-Host 'A733_SPEC=GEN2_2CPU_4GB_RAM_64GB_DYNAMIC_VHDX'
Write-Host 'A733_NETWORK_POLICY=ZERO_VM_NETWORK_ADAPTERS_NO_VSWITCH'
Write-Host 'A733_ORIGINAL_LAB=OFF_NO_SWITCH_SNAPSHOT_PRESERVED'
Write-Host 'A733_NO_OS_IMAGE_OR_GUEST_BOOT_IN_THIS_PHASE'
Write-Host 'A733_WFP_EXECUTION_AUTHORIZED=False'
Write-Host 'A733_PRODUCTION_AUTHORIZED=False'

if (-not $Create) {
    Write-Host 'A733_PREVIEW_ONLY=True'
    Write-Host 'A733_VM_NOT_CREATED=True'
    return
}

if (-not $PSCmdlet.ShouldProcess($NewVMName,
    'Create one disconnected disposable Gen2 VM with a new private 64GB VHDX')) {
    Write-Host 'A733_CREATION_DECLINED_OR_WHATIF=True'
    return
}

# No delete-on-error: if a partial create occurs, stop and inspect it manually.
# Never attempt cleanup by guessing VM identities, paths or other objects.
New-Item -ItemType Directory -Path $newRoot -ErrorAction Stop | Out-Null
New-Item -ItemType Directory -Path $newDiskDir -ErrorAction Stop | Out-Null
$vmParams = @{
    Name = $NewVMName
    Generation = 2
    MemoryStartupBytes = $MemoryBytes
    NewVHDPath = $newDiskPath
    NewVHDSizeBytes = $DiskBytes
    Path = $newRoot
    ErrorAction = 'Stop'
}
$created = New-VM @vmParams
if ($created.Name -cne $NewVMName) {
    Fail 'NEW_VM_IDENTITY_MISMATCH'
}

Set-VM -VM $created -ProcessorCount 2 -AutomaticStartAction Nothing -AutomaticCheckpointsEnabled $false -CheckpointType Standard -ErrorAction Stop
Set-VMFirmware -VM $created -EnableSecureBoot On -ErrorAction Stop

# Only adapter objects belonging to this newly-created VM may be removed.
$newAdapters = @(Get-VMNetworkAdapter -VM $created -ErrorAction Stop)
if ($newAdapters.Count -gt 0) {
    $newAdapters | Remove-VMNetworkAdapter -Confirm:$false -ErrorAction Stop
}

$verified = Get-VM -Name $NewVMName -ErrorAction Stop
$verifiedAdapters = @(Get-VMNetworkAdapter -VM $verified -ErrorAction Stop)
$verifiedDisks = @(Get-VMHardDiskDrive -VM $verified -ErrorAction Stop)
if ($verified.Id -ne $created.Id -or
    [string] $verified.State -ne 'Off' -or
    $verified.Generation -ne 2 -or
    $verifiedAdapters.Count -ne 0 -or
    $verifiedDisks.Count -ne 1 -or
    -not [string]::Equals([string] $verifiedDisks[0].Path,
             $newDiskPath, [System.StringComparison]::OrdinalIgnoreCase)) {
    Fail 'POSTCREATE_DISK_VM_OR_ZERO_NETWORK_CHECK_FAILED'
}
if ($verified.AutomaticCheckpointsEnabled -ne $false) {
    Fail 'AUTOMATIC_CHECKPOINTS_NOT_DISABLED'
}
CheckOldLab -ExpectedVMId $oldId -ExpectedSnapshotId $oldSnapshotId
if (-not (Test-Path -LiteralPath $newDiskPath -PathType Leaf)) {
    Fail 'NEW_VHDX_MISSING'
}

Write-Host ('A733_CREATED_VM_ID=' + [string] $verified.Id)
Write-Host ('A733_CREATED_VM_NAME=' + $verified.Name)
Write-Host ('A733_CREATED_VM_STATE=' + [string] $verified.State)
Write-Host ('A733_CREATED_VM_NETWORK_ADAPTERS=' + [string] $verifiedAdapters.Count)
Write-Host 'A733_NEW_VM_OFFLINE_CREATION_VERIFIED=True'
Write-Host 'A733_ORIGINAL_LAB_UNCHANGED_CHECKS_PASSED=True'
Write-Host 'A733_GUEST_WINDOWS_NOT_INSTALLED_YET=True'
Write-Host 'A733_WFP_EXECUTION_AUTHORIZED=False'
Write-Host 'A733_PRODUCTION_AUTHORIZED=False'
