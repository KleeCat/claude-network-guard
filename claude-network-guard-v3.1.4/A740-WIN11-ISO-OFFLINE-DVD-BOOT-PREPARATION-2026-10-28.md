# A.7.40 — Windows 11 官方 ISO 的离线 DVD 挂载与 UEFI 启动顺序准备

**2026-10-28 JST；HOST ACTION COMPLETED / DVD ATTACH + FIRST BOOT VERIFIED；新 VM 仍 Off、零网卡；GUEST Windows 尚未安装；WFP NOT RUN；PRODUCTION NO-GO。**

> **已由用户 Windows HOST 真实执行并通过验收，不要重复运行本文件的 A.7.40 设备挂载命令。** 下文完整命令仅作为历史审计记录。

## 本机已核实前置证据

用户 Windows HOST 的 A.7.39 成功输出明确：新 VM `CNG-A7-Disposable-Offline-20261028`，准确 UUID `4fd64c9b-5e10-401a-a834-d3996200e315`，Off、零虚拟网卡、vTPM True、保护器 5207 字节；旧 `CNG-WFP-Lab` Off/无 vSwitch、`Before-WFP-Lab` 前后 ID 不变。A.7.33 的全量读回及 A.7.34 的修正显示固定 4 GiB、2vCPU、Gen2、SecureBoot On、单独 64GiB 动态 VHDX。

本机 ISO `D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso` 先前经用户 A.7.36 完整 SHA-256 核对，等于微软官方简体中文 x64 下载基准 `B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0`。在本阶段实际挂载前再次计算哈希，若文件在两轮之间被改动，则停止。

## 技术说明（已核对微软官方文档）

- [微软 Hyper-V Gen2 功能表](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/plan/should-i-create-a-generation-1-or-2-virtual-machine-in-hyper-v)：由 `New-VM` 创建的 Gen2 VM 默认**不带 DVD 驱动器**；只支持 ISO 形式的 DVD，可从 Gen2 SCSI DVD/硬盘启动。
- [Add-VMDvdDrive](https://learn.microsoft.com/en-us/powershell/module/hyper-v/add-vmdvddrive) 与 [Set-VMDvdDrive](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmdvddrive)：对指定 VM 添加或配置 DVD 驱动器的 ISO 路径。
- [Set-VMFirmware](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmfirmware)：`-FirstBootDevice` 可以指定 DVDDrive；与会删除未列出启动项的 `-BootOrder` 不同，适合本阶段仅将已附接 DVD 设为第一启动项。

## 作用域和不可变条件

这不是只读命令；仅在全部前置审查通过后**对准确新 VM** 修改 DVD 设备（无则添加、有一台且空则挂载；多台、已有 ISO 则停止）和该 VM 的 UEFI 第一启动设备。脚本**不**调用 Start-VM、Stop-VM、Connect-VMNetworkAdapter、New-VMSwitch、Mount-DiskImage 或任何 HOST 网络/WFP 命令。没有自动运行 Windows 安装程序；ISO 是作为新 VM 的虚拟 DVD 附接，而不是挂载到 HOST 的驱动器。

安全门禁：准确 VM ID/Off/Gen2/零网卡、固定内存/SecureBoot/vTPM 与非占位 Key Protector、单一准确 VHDX、ISO 完整 SHA、原实验机 Off/无已连接 vSwitch/原快照相同；后置独立读回新 VM 的 DVD/Offline 和旧 VM 的身份与快照。若任一步发生错误，特别是已经创建 DVD 后写固件失败，**不自动清理或重新运行整个块**，先把实际错误和设备状态带回。从 `Get-VMFirmware.BootOrder[0].Device.Id` 与新 VM DVD 设备唯一 `Id` 做精确一致性检查，若不一致则停止；输出首启动项的 BootType/Device.Name 供进一步核验，不使用易受语言差异影响的字符串推断。

## 用户本机管理员 PowerShell 一次粘贴（尚未执行）

```powershell
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Hyper-V -ErrorAction Stop

    $name = 'CNG-A7-Disposable-Offline-20261028'
    $id = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
    $expectedDisk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028.vhdx'
    $iso = 'D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso'
    $isoSha = 'B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0'

    $vm = Get-VM -Name $name -ErrorAction Stop
    if ($vm.Id -ne $id -or $vm.Generation -ne 2 -or [string]$vm.State -ne 'Off' -or
        @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A740_ABORT_VM_ID_STATE_OR_OFFLINE_MISMATCH'
    }
    $mem = Get-VMMemory -VM $vm -ErrorAction Stop
    $fw = Get-VMFirmware -VM $vm -ErrorAction Stop
    $security = Get-VMSecurity -VM $vm -ErrorAction Stop
    $kp = Get-VMKeyProtector -VM $vm -ErrorAction Stop
    if ($mem.Startup -ne 4GB -or $mem.DynamicMemoryEnabled -or
        [string]$fw.SecureBoot -ne 'On' -or -not $security.TpmEnabled -or
        $kp -isnot [byte[]] -or $kp.Length -le 4) {
        throw 'A740_ABORT_MEMORY_SECUREBOOT_OR_TPM_MISMATCH'
    }
    $disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($disks.Count -ne 1 -or
        -not [string]::Equals([string]$disks[0].Path,$expectedDisk,
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A740_ABORT_NEW_VM_DISK_MISMATCH'
    }

    $old = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldId = $old.Id
    $snap = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ([string]$old.State -ne 'Off' -or $snap.Count -ne 1 -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A740_ABORT_ORIGINAL_LAB_MISMATCH'
    }
    $oldSnapshotId = $snap[0].Id

    if (-not (Test-Path -LiteralPath $iso -PathType Leaf)) {
        throw 'A740_ABORT_ISO_MISSING'
    }
    $actualSha = (Get-FileHash -LiteralPath $iso -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($actualSha -ne $isoSha) {
        throw 'A740_ABORT_ISO_SHA256_MISMATCH'
    }
    $dvd = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
    if ($dvd.Count -gt 1 -or
        ($dvd.Count -eq 1 -and -not [string]::IsNullOrWhiteSpace([string]$dvd[0].Path))) {
        throw 'A740_ABORT_EXISTING_DVD_CONFIG_REVIEW'
    }

    # Scope-limited writes: attach ISO on this exact new VM and set DVD first.
    if ($dvd.Count -eq 0) {
        Add-VMDvdDrive -VM $vm -Path $iso -ErrorAction Stop
    } else {
        Set-VMDvdDrive -VMDvdDrive $dvd[0] -Path $iso -ErrorAction Stop
    }

    $dvdAfter = @(Get-VMDvdDrive -VMName $name -ErrorAction Stop)
    if ($dvdAfter.Count -ne 1 -or
        -not [string]::Equals([string]$dvdAfter[0].Path, $iso,
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A740_ABORT_DVD_READBACK_FAILED_STOP_NO_RETRY'
    }
    $mid = Get-VM -Name $name -ErrorAction Stop
    if ($mid.Id -ne $id -or [string]$mid.State -ne 'Off' -or
        @(Get-VMNetworkAdapter -VM $mid -ErrorAction Stop).Count -ne 0) {
        throw 'A740_ABORT_OFFLINE_STATE_CHANGED_STOP_NO_RETRY'
    }
    Set-VMFirmware -VM $mid -FirstBootDevice $dvdAfter[0] -ErrorAction Stop

    $after = Get-VM -Name $name -ErrorAction Stop
    $lastDVD = @(Get-VMDvdDrive -VM $after -ErrorAction Stop)
    $lastFw = Get-VMFirmware -VM $after -ErrorAction Stop
    $bootEntries = @($lastFw.BootOrder)
    if ($bootEntries.Count -lt 1 -or $null -eq $bootEntries[0].Device -or
        -not [string]::Equals([string]$bootEntries[0].Device.Id,
            [string]$lastDVD[0].Id, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A740_ABORT_DVD_NOT_FIRST_BOOT_DEVICE_STOP_NO_RETRY'
    }
    $first = $bootEntries[0]
    if ($after.Id -ne $id -or [string]$after.State -ne 'Off' -or
        @(Get-VMNetworkAdapter -VM $after -ErrorAction Stop).Count -ne 0 -or
        $lastDVD.Count -ne 1 -or
        -not [string]::Equals([string]$lastDVD[0].Path,$iso,
            [System.StringComparison]::OrdinalIgnoreCase) -or
        [string]$lastFw.SecureBoot -ne 'On') {
        throw 'A740_ABORT_FINAL_VM_OR_ISO_READBACK_FAILED_STOP_NO_RETRY'
    }

    $oldAfter = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $snapAfter = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ($oldAfter.Id -ne $oldId -or [string]$oldAfter.State -ne 'Off' -or
        $snapAfter.Count -ne 1 -or $snapAfter[0].Id -ne $oldSnapshotId -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A740_ABORT_ORIGINAL_LAB_POSTCHECK_FAILED_STOP_NO_RETRY'
    }

    Write-Host 'A740_OFFLINE_ISO_ATTACHED_VERIFIED=True'
    Write-Host ('A740_VM_ID=' + [string]$after.Id)
    Write-Host ('A740_VM_STATE=' + [string]$after.State)
    Write-Host ('A740_ISO_PATH=' + [string]$lastDVD[0].Path)
    Write-Host 'A740_ISO_SHA256_MATCHED=True'
    Write-Host 'A740_BOOT_ORDER_FIRST_DVD_VERIFIED=True'
    Write-Host ('A740_BOOT_ORDER_FIRST_TYPE=' + [string]$first.BootType)
    Write-Host ('A740_BOOT_ORDER_FIRST_DEVICE_NAME=' + [string]$first.Device.Name)
    Write-Host ('A740_NEW_VM_NETWORK_ADAPTERS=' + [string]@(Get-VMNetworkAdapter -VM $after -ErrorAction Stop).Count)
    Write-Host 'A740_ORIGINAL_LAB_UNCHANGED=True'
    Write-Host 'A740_NO_BOOT_NO_GUEST_INSTALL=True'
    Write-Host 'A740_WFP_EXECUTION_AUTHORIZED=False'
    Write-Host 'A740_PRODUCTION_AUTHORIZED=False'
}
```

## 下一阶段

收到本机 `A740_OFFLINE_ISO_ATTACHED_VERIFIED=True` 及 `A740_BOOT_ORDER_FIRST_DVD_VERIFIED=True` 行后，确认 DVD 的首启动配置；然后再进入**仅新 VM 的离线 Hyper-V 控制台启动**与安装引导。Windows 11 26H2 的 Home/Pro 初始 OOBE 可能要求联网/微软账户，不能因此给 VM 临时接入外网；如屏幕阻塞，则先停留在干净状态并单独审核合法、可靠的离线配置方法。真正 Guest OS 安装、快照/恢复演练与 WFP 均 NOT_RUN。原 `CNG-WFP-Lab`、HOST/Claude/Clash/WSL/网络保持不变，WFP writer 另需单独许可。

## 本机实际执行输出：A.7.40 完成（非 CI）

用户在 Windows 管理员 PowerShell 一次粘贴上述操作块，预检、仅新 VM 的 DVD 设备配置、只读 EFI BootOrder[0] 设备 ID 核对、原实验机检查点/零连接交换机前后对照均通过。最终控制台记录：

```text
A740_OFFLINE_ISO_ATTACHED_VERIFIED=True
A740_VM_ID=4fd64c9b-5e10-401a-a834-d3996200e315
A740_VM_STATE=Off
A740_ISO_PATH=D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso
A740_ISO_SHA256_MATCHED=True
A740_BOOT_ORDER_FIRST_DVD_VERIFIED=True
A740_BOOT_ORDER_FIRST_TYPE=Drive
A740_BOOT_ORDER_FIRST_DEVICE_NAME=DVD 驱动器 on SCSI controller number 0 at location 1
A740_NEW_VM_NETWORK_ADAPTERS=0
A740_ORIGINAL_LAB_UNCHANGED=True
A740_NO_BOOT_NO_GUEST_INSTALL=True
A740_WFP_EXECUTION_AUTHORIZED=False
A740_PRODUCTION_AUTHORIZED=False
```

**验收结论：A740_HOST_ISO_DVD_BOOT_PREPARATION_VERIFIED=True**。DVD ISO 在该准确新 VM 内可被配置读回；ISO 哈希本轮再验一次相符；DVD 的设备 ID 与第一启动项完全匹配，不能仅由 BootType=Drive 推断 DVD，但实际脚本同时完成了精确设备 ID 的比较。新 VM 关机、零网卡，旧 Lab Off/无已连接交换机/原检查点 ID 未变化。**未启动 Guest、未确认 ISO 在虚拟机固件中实际引导成功、未安装系统。**

下一步已准备 [A.7.41 离线控制台引导核验](A741-OFFLINE-WIN11-INSTALLER-BOOT-CONSOLE-2026-10-28.md)，需用户在自己 Windows HOST 的 VMConnect GUI 对准确新 VM 启动；此阶段不操作旧 VM、HOST 网络或 WFP。
