param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$control = 'C:\CDKTemp\CNG-A704-IPC-20261107'
$root = 'D:\Hyper-V\CNG-A704-IPC-20261107'
$vhd = Join-Path $root 'Guest\Guest.vhdx'
$name = 'CNG-A704-IPC'
$inventory = Get-Content -LiteralPath (Join-Path $control 'inventory.json') -Raw | ConvertFrom-Json
if ($inventory.Scratch -cne $root) { throw 'A704_CLEAN_SCRATCH_SCOPE' }
function Get-ProtectedProof {
    foreach ($row in $inventory.Protected) {
        $vm = Get-VM -Id ([guid]$row.Id)
        $nics = @(Get-VMNetworkAdapter -VM $vm)
        $points = @(Get-VMSnapshot -VM $vm)
        $drives = @(Get-VMHardDiskDrive -VM $vm)
        if ($vm.Name -cne $row.Name -or $vm.State -ne 'Off' -or $vm.Generation -ne $row.Generation -or
            $nics.Count -ne $row.Adapters.Count -or @($nics | Where-Object { $_.SwitchId -or $_.Id -cnotin @($row.Adapters | ForEach-Object Id) }).Count -or
            $points.Count -ne $row.Checkpoints.Count -or @($points | Where-Object { [string]$_.Id -notin @($row.Checkpoints | ForEach-Object Id) }).Count -or
            $drives.Count -ne $row.Disks.Count -or @($drives | Where-Object Path -cnotin @($row.Disks | ForEach-Object Path)).Count) { throw 'A704_CLEAN_PROTECTED_STATE' }
        foreach ($drive in $drives) {
            $disk = Get-VHD -Path $drive.Path
            $expected = $row.Disks | Where-Object Path -ceq $drive.Path
            if ($disk.ParentPath -cne $expected.ParentPath -or $disk.Size -ne $expected.Size -or $disk.FileSize -ne $expected.FileSize) { throw 'A704_CLEAN_PROTECTED_DISK' }
        }
        @{Id=[string]$vm.Id;Name=$vm.Name;State=[string]$vm.State;Adapters=@($nics | ForEach-Object Id);Disks=@($drives | ForEach-Object Path);Checkpoints=@($points | ForEach-Object { [string]$_.Id })}
    }
}
$before = @(Get-ProtectedProof)
$recordPath = Join-Path $control 'guest-vm-created.json'
$named = @(Get-VM | Where-Object Name -ceq $name)
$removedId = $null
if ($named.Count) {
    if ($named.Count -ne 1 -or -not (Test-Path -LiteralPath $recordPath -PathType Leaf)) { throw 'A704_CLEAN_UNPINNED_VM' }
    $record = Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
    $vm = $named[0]
    $drives = @(Get-VMHardDiskDrive -VM $vm)
    if ($record.Name -cne $name -or $vm.Id -ne [guid]$record.Id -or $record.Disk -cne $vhd -or
        $vm.Id -in @($inventory.Protected.Id | ForEach-Object { [guid]$_ }) -or $vm.State -ne 'Off' -or $vm.Generation -ne 2 -or
        @(Get-VMNetworkAdapter -VM $vm).Count -ne 0 -or @(Get-VMSnapshot -VM $vm).Count -ne 0 -or
        $drives.Count -ne 1 -or $drives[0].Path -cne $vhd) { throw 'A704_CLEAN_VM_SCOPE' }
    Remove-VM -VM $vm -Force
    $removedId = [string]$vm.Id
}
if (@(Get-VM | Where-Object Name -ceq $name).Count) { throw 'A704_CLEAN_VM_REMAINS' }
if (Test-Path -LiteralPath $root) {
    $objects = @(Get-Item -LiteralPath $root -Force; Get-ChildItem -LiteralPath $root -Force -Recurse)
    if (@($objects | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -or
        @(Get-ChildItem -LiteralPath $root -Force | Where-Object { $_.Name -cne 'Guest' -or -not $_.PSIsContainer }).Count) { throw 'A704_CLEAN_SCRATCH_CONTENTS' }
    $prefix = $root + '\'
    if (@(Get-VM | Get-VMHardDiskDrive | Where-Object { $_.Path -and $_.Path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) }).Count) { throw 'A704_CLEAN_SCRATCH_REFERENCED' }
    if ((Test-Path -LiteralPath $vhd) -and (Get-VHD -Path $vhd).Attached) { throw 'A704_CLEAN_VHD_ATTACHED' }
    Remove-Item -LiteralPath $root -Recurse -Force
}
$credential = Join-Path $control 'guest-disposable.dpapi.clixml'
if (Test-Path -LiteralPath $credential -PathType Leaf) { Remove-Item -LiteralPath $credential -Force }
if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $credential) -or
    (Get-DiskImage -ImagePath $inventory.Iso.Path).Attached) { throw 'A704_CLEAN_ARTIFACT_REMAINS' }
$after = @(Get-ProtectedProof)
@{RemovedVM=$removedId;ScratchRemoved=$true;FreshCredentialRemoved=$true;ISOUnmounted=$true;ProtectedUnchanged=$true;ProtectedBefore=$before;ProtectedAfter=$after;UTC=[DateTime]::UtcNow.ToString('o')} |
    ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $control 'topology-cleanup.json') -Encoding UTF8
