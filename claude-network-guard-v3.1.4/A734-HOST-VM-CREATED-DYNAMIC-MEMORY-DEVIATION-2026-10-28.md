# A.7.34 — 用户本机新 VM 创建成功；动态内存偏差与修正门禁

**2026-10-28 JST；HOST 创建已由用户提供的本机控制台输出证实；固定内存验收尚未通过；Windows GUEST/快照恢复/WFP 未执行；PRODUCTION NO-GO。**

## 1. 用户本机实际证据（不是 CI）

用户在 Windows 管理员 PowerShell 运行了 SHA-256 核对后的 A.7.33 `a733_prepare_separate_offline_hyperv_vm.ps1`，指定 `-StorageRoot 'D:\Hyper-V'`（通过交互输入），只读预检通过后在创建确认提示输入 `Y`。主脚本输出：

- `A733_NEW_VM_OFFLINE_CREATION_VERIFIED=True`
- `A733_ORIGINAL_LAB_UNCHANGED_CHECKS_PASSED=True`
- `A733_GUEST_WINDOWS_NOT_INSTALLED_YET=True`
- `A733_WFP_EXECUTION_AUTHORIZED=False` / `A733_PRODUCTION_AUTHORIZED=False`

**实际新 VM ID：`4fd64c9b-5e10-401a-a834-d3996200e315`**；名称 `CNG-A7-Disposable-Offline-20261028`；位置 `D:\Hyper-V\CNG-A7-Disposable-Offline-20261028`。

随后同次控制台独立的 `Get-VM`、`Get-VMMemory`、`Get-VHD`、`Get-VMFirmware` 等只读结果：

| 属性 | 本机读回 | 计划 | 判断 |
|---|---|---|---|
| State / Generation | Off / 2 | Off / 2 | 一致 |
| ProcessorCount / StartupMemoryGiB | 2 / 4 | 2 / 4 | 一致 |
| DynamicMemoryEnabled | **true** | **false** | **偏差，必须纠正并复核** |
| AutomaticStartAction | Nothing | Nothing | 一致 |
| AutomaticCheckpointsEnabled / CheckpointType | false / Standard | false / Standard | 一致 |
| SecureBoot | On | On | 一致 |
| NetworkAdapterCount / MountedIsoCount | 0 / 0 | 0 / 0 | 一致 |
| DiskCount / DiskFormat / DiskType | 1 / VHDX / Dynamic | 1 / VHDX / Dynamic | 一致 |
| DiskVirtualSizeGiB / HasParentDisk | 64 / false | 64 / false | 一致 |

**结论：A.7.33 VM 创建成功，不能说整个配置全部 PASS。** `New-VM -MemoryStartupBytes 4GB` 配置了启动内存，却没有显式关闭动态内存；之前 CI 472/472 源码/安全测试与 Windows 24/24 AST 静态检查没有覆盖真实宿主 Hyper-V 默认动态内存状态。不得用静态成功或主脚本创建成功标记覆盖上述偏差。

不得重跑 A.7.33 创建脚本或再建第二台 VM，也不得触碰旧 `CNG-WFP-Lab`、创建或连接 vSwitch、启动任何 VM、修改 HOST/WFP/真实 Claude/Clash/WSL。以下仅限**已创建且处于 Off 的这台 VM** 的内存设置修正。

## 2. HOST 人工执行：精确 ID 限定的固定内存纠正与读回

本命令未在用户 HOST 执行，**状态 PENDING_HOST_ACTION**。在宿主机管理员 Windows PowerShell 运行整个块；它先核验新 VM 的准确 ID、关机、Generation、4 GiB 初始内存、零网卡、唯一且准确的新磁盘，并再次确认旧 Lab Off/无连接交换机、具有唯一的 `Before-WFP-Lab` 检查点，然后仅当动态内存为 true 时调用 `Set-VMMemory`。不启动 VM、不改旧 Lab、不安装系统。遇到不匹配立即抛错，不做清理或重试。

```powershell
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Hyper-V -ErrorAction Stop
    $name = 'CNG-A7-Disposable-Offline-20261028'
    $id = [guid] '4fd64c9b-5e10-401a-a834-d3996200e315'
    $disk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028.vhdx'
    $vm = Get-VM -Name $name -ErrorAction Stop
    if ($vm.Id -ne $id -or [string] $vm.State -ne 'Off' -or $vm.Generation -ne 2) {
        throw 'A734_ABORT_VM_ID_STATE_OR_GENERATION_MISMATCH'
    }
    if (@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A734_ABORT_NEW_VM_NETWORK_NOT_ZERO'
    }
    $disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($disks.Count -ne 1 -or -not [string]::Equals([string]$disks[0].Path, $disk, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'A734_ABORT_NEW_VM_DISK_MISMATCH'
    }
    $memory = Get-VMMemory -VM $vm -ErrorAction Stop
    if ($memory.Startup -ne 4GB) { throw 'A734_ABORT_STARTUP_MEMORY_MISMATCH' }

    $old = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldId = $old.Id
    $snaps = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ([string]$old.State -ne 'Off' -or $snaps.Count -ne 1 -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
          Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A734_ABORT_ORIGINAL_LAB_NOT_BASELINE'
    }
    $oldSnapshotId = $snaps[0].Id

    if ($memory.DynamicMemoryEnabled) {
        Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes 4GB -ErrorAction Stop
    }
    $afterVm = Get-VM -Name $name -ErrorAction Stop
    $after = Get-VMMemory -VM $afterVm -ErrorAction Stop
    if ($afterVm.Id -ne $id -or [string]$afterVm.State -ne 'Off' -or
        $after.DynamicMemoryEnabled -or $after.Startup -ne 4GB -or
        @(Get-VMNetworkAdapter -VM $afterVm -ErrorAction Stop).Count -ne 0) {
        throw 'A734_ABORT_POSTCHANGE_READBACK_FAILED'
    }
    $oldAfter = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldSnaps = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ($oldAfter.Id -ne $oldId -or [string]$oldAfter.State -ne 'Off' -or
        $oldSnaps.Count -ne 1 -or $oldSnaps[0].Id -ne $oldSnapshotId -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
          Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A734_ABORT_ORIGINAL_LAB_POSTCHECK_FAILED'
    }
    Write-Host 'A734_FIXED_MEMORY_VERIFIED=True'
    Write-Host ('A734_VM_ID=' + [string] $afterVm.Id)
    Write-Host ('A734_VM_STATE=' + [string] $afterVm.State)
    Write-Host ('A734_STARTUP_MEMORY_GIB=' + [string]($after.Startup / 1GB))
    Write-Host ('A734_DYNAMIC_MEMORY_ENABLED=' + [string] $after.DynamicMemoryEnabled)
    Write-Host 'A734_ORIGINAL_LAB_POSTCHECK_PASSED=True'

    if (Test-Path -LiteralPath 'D:\ISO' -PathType Container) {
        $images = @(Get-ChildItem -LiteralPath 'D:\ISO' -File -Filter '*.iso' -ErrorAction Stop)
        if ($images.Count -eq 0) {
            Write-Host 'A734_ISO_IN_D_ISO=NONE'
        } else {
            Write-Host 'A734_ISO_INVENTORY_BEGIN'
            $images | Select-Object FullName, @{Name='SizeGiB';Expression={[math]::Round($_.Length/1GB,2)}} |
                Format-Table -AutoSize
            Write-Host 'A734_ISO_INVENTORY_END'
        }
    } else {
        Write-Host 'A734_ISO_DIRECTORY_NOT_FOUND'
    }
    Write-Host 'A734_GUEST_WINDOWS_NOT_INSTALLED_YET=True'
    Write-Host 'A734_WFP_EXECUTION_AUTHORIZED=False'
    Write-Host 'A734_PRODUCTION_AUTHORIZED=False'
}
```

将 `A734_...` 行（或完整错误）及若存在的 ISO 列表带回。ISO 列表仅证明文件存在，**不证明来源合法、内容可信或 SHA 匹配**；ISO 不会在本轮挂载。修正输出只有用户 HOST 运行后才可从 PENDING 改为 VERIFIED。

## 3. 后续阶段仍保持禁止

Windows 尚未安装；Guest OS 镜像哈希、可信来源、离线控制台独立救援、干净 checkpoint、一次无 WFP 的恢复演练及 A.7.32 具体 WFP writer 授权均缺失。独立离线 VM 的创建授权不等于 WFP 写入授权。A7-01 至 A7-13 实际 WFP/联网验收仍 NOT_RUN；PRODUCTION NO-GO。

## 4. 依据

- [微软 Set-VMMemory](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmmemory?view=windowsserver2025-ps)：可对指定 VirtualMachine 对象设置 `-DynamicMemoryEnabled $false` 和 `-StartupBytes`。
- [A.7.33 创建脚本及历史验证](A733-NEW-OFFLINE-HYPERV-VM-PREPARATION-2026-10-28.md)。
- 当前文档的 VM 创建与配置数据来自用户在本会话给出的本机 PowerShell 原始输出；本轮 GitHub 提交不是 HOST 执行或独立第三方认证。
