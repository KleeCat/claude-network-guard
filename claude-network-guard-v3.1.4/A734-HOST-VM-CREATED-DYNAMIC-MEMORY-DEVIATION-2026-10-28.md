# A.7.34 — 用户本机新 VM 创建成功；动态内存偏差已修正

**2026-10-28 JST；HOST 创建与后续固定内存修正均已由用户本机控制台输出证实；新 VM 配置达到计划（依据创建后全量读回与修正后内存/身份/关机读回组合判断）；Windows GUEST/快照恢复/WFP 未执行；PRODUCTION NO-GO。**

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

**当时创建后、修正前的结论：A.7.33 VM 创建成功，但整套配置尚不能 PASS。** `New-VM -MemoryStartupBytes 4GB` 配置了启动内存，却没有显式关闭动态内存；之前 CI 472/472 源码/安全测试与 Windows 24/24 AST 静态检查没有覆盖真实宿主 Hyper-V 默认动态内存状态。不得用静态成功或主脚本创建成功标记覆盖上述偏差。

不得重跑 A.7.33 创建脚本或再建第二台 VM，也不得触碰旧 `CNG-WFP-Lab`、创建或连接 vSwitch、启动任何 VM、修改 HOST/WFP/真实 Claude/Clash/WSL。以下仅限**已创建且处于 Off 的这台 VM** 的内存设置修正。

## 2. HOST 人工执行：精确 ID 限定的固定内存纠正与读回

下方为早前准备的较严格宿主核验与修正命令，**没有证据表明用户执行了这一完整版本；保留作历史审计参考，不必再运行**。用户实际执行的短版修正及读回见 §2.1。该预案要求在宿主机管理员 Windows PowerShell 运行整个块；它先核验新 VM 的准确 ID、关机、Generation、4 GiB 初始内存、零网卡、唯一且准确的新磁盘，并再次确认旧 Lab Off/无连接交换机、具有唯一的 `Before-WFP-Lab` 检查点，然后仅当动态内存为 true 时调用 `Set-VMMemory`。不启动 VM、不改旧 Lab、不安装系统。遇到不匹配立即抛错，不做清理或重试。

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

上方预案本身未实际运行，所以没有它的 `A734_...` 日志。ISO 列表尚未采集，**文件存在、可信来源或 SHA 均未验证**。真实修正结果见下一节。


## 2.1 已收到的 HOST 真实修正证据：VERIFIED（不是 CI）

用户随后在 Windows 管理员 PowerShell 实际运行了一个**更短的**修正块，按 `Get-VM` 读回新 VM、用固定 ID `4fd64c9b-5e10-401a-a834-d3996200e315` 校验身份、要求 Off/Generation 2/零网卡/唯一且路径精准的 VHDX，确认原 `CNG-WFP-Lab` 为 Off，要求初始内存 4GB，再实际调用：

```powershell
Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes 4GB -ErrorAction Stop
```

同次从 `Get-VMMemory -VM $vm` 和再次 `Get-VM` 实际返回：

```text
VMName               : CNG-A7-Disposable-Offline-20261028
VMId                 : 4fd64c9b-5e10-401a-a834-d3996200e315
State                : Off
StartupMemoryGiB     : 4
DynamicMemoryEnabled : False
```

**验收结论：固定内存偏差已真实修正，A.7.34 内存项 PASS。** 与 §1 的完整初始读回合并后，新 VM 的计划配置已验收；不需要重建或再次执行 A.7.33。这里**不**将简版命令误写成完整 §2 脚本已执行；简版仅再次检查旧 Lab 为 Off，并未再次逐项读回旧 Lab 检查点 ID，因此原检查点保持原样的最新直接证据仍来自 A.7.33 创建时的 pre/post-check，而不是内存更改后的新对照。只要未来读取发现任何偏差，必须重新标记并停止。

**当前状态：VM_CREATED / VM_CONFIG_ACCEPTED；GUEST_OS_NOT_INSTALLED；ISO_NOT_INVENTORIED；SNAPSHOT_RECOVERY_NOT_TESTED；WFP_NOT_RUN；PRODUCTION_NO_GO。**

## 3. 后续阶段仍保持禁止

Windows 尚未安装；Guest OS 镜像哈希、可信来源、离线控制台独立救援、干净 checkpoint、一次无 WFP 的恢复演练及 A.7.32 具体 WFP writer 授权均缺失。独立离线 VM 的创建授权不等于 WFP 写入授权。A7-01 至 A7-13 实际 WFP/联网验收仍 NOT_RUN；PRODUCTION NO-GO。

## 4. 依据

- [微软 Set-VMMemory](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmmemory?view=windowsserver2025-ps)：可对指定 VirtualMachine 对象设置 `-DynamicMemoryEnabled $false` 和 `-StartupBytes`。
- [A.7.33 创建脚本及历史验证](A733-NEW-OFFLINE-HYPERV-VM-PREPARATION-2026-10-28.md)。
- 当前文档的 VM 创建与配置数据来自用户在本会话给出的本机 PowerShell 原始输出；本轮 GitHub 提交不是 HOST 执行或独立第三方认证。


## 5. 下一步：仅只读盘点本机 D:\\ISO 的安装介质

用户先前文件管理器截图可见 `D:\ISO` 文件夹，但无法据截图认定里面有 ISO，也没有任何镜像的哈希或可信来源证据。下一步仅在 HOST 上列出 `D:\ISO` 下的 ISO 文件名、路径、大小和修改时间。**不读取敏感文件内容、不联网、不挂载、不启动 VM、不写入宿主。** 随后再针对选定的可信 Windows 安装 ISO 核对 SHA-256、版本和与 Gen2 / 离线安装要求的兼容性。

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $vm = Get-VM -Name 'CNG-A7-Disposable-Offline-20261028' -ErrorAction Stop
    if ($vm.Id -ne [guid]'4fd64c9b-5e10-401a-a834-d3996200e315' -or
        [string]$vm.State -ne 'Off' -or
        @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A735_ABORT_VM_ID_STATE_OR_OFFLINE_MISMATCH'
    }
    $root = 'D:\ISO'
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        throw 'A735_ISO_DIRECTORY_NOT_FOUND'
    }
    $images = @(Get-ChildItem -LiteralPath $root -File -Recurse -Filter '*.iso' -ErrorAction Stop)
    Write-Host 'A735_ISO_INVENTORY_BEGIN'
    if ($images.Count -eq 0) {
        Write-Host 'A735_NO_ISO_FOUND=True'
    } else {
        $images | Sort-Object FullName |
            Select-Object Name, FullName,
                @{Name='SizeGiB';Expression={[math]::Round($_.Length/1GB,2)}},
                LastWriteTime |
            ConvertTo-Json -Depth 3
    }
    Write-Host 'A735_ISO_INVENTORY_END'
    Write-Host 'A735_VM_OFF_AND_ZERO_NETWORK_VERIFIED=True'
}
```

请回传 A735 标记间的列表或错误；路径中任何不想共享的信息可遮盖，文件名与大小请尽量保留以便选择。仅此列表不能证明镜像真实性；未得到用户本机输出前不得将 ISO 盘点状态改为 DONE。
