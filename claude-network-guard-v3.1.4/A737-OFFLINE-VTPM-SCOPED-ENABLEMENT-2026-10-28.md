# A.7.37 — 新离线 Hyper-V VM 的虚拟 TPM 限域启用与独立读回

**2026-10-28 JST；HOST 已执行预检但在现有 Key Protector 非空检查处主动停止（未写入）；VTPM NOT VERIFIED；GUEST OS NOT INSTALLED / WFP NOT RUN / PRODUCTION NO-GO。**

> **历史脚本已暂停/弃用，严禁重新运行本文件旧执行块。** 用户提供的首次执行日志触发 `A737_ABORT_PREEXISTING_KEY_PROTECTOR_MANUAL_REVIEW`；中断位置在 `Set-VMKeyProtector` 与 `Enable-VMTPM` 之前，因此**该次执行无这两项写入**。原判断 `@($existingKP).Count -gt 0` 过于粗略：非空返回未必等于实际配置了 Key Protector。微软维护的归档 `GuardedFabricTools` 在判断预先配置保护器时使用 `$kp.Length -gt 4`；用户已在 A.7.38 的本机只读诊断中实际确认 `System.Byte[]`、长度 **4**、TPM False、VM Off，属于该历史实现的初始占位数据情形。见 [A.7.38 诊断](A738-VTPM-KEY-PROTECTOR-READONLY-DIAGNOSTIC-2026-10-28.md)。**后续仅使用 [A.7.39 修正版](A739-VTPM-FOUR-BYTE-PLACEHOLDER-CORRECTION-2026-10-28.md)；旧 A.7.37 整块不可重跑，vTPM 尚未实际开启。**

## 证据前置

A.7.33–A.7.34 用户 Windows HOST 回传确认：已创建 `CNG-A7-Disposable-Offline-20261028`，准确 ID `4fd64c9b-5e10-401a-a834-d3996200e315`，存储 `D:\Hyper-V`，Gen2、2CPU、固定 4 GiB 内存、64GiB 动态 VHDX、Secure Boot On、Off、零网卡、零挂载 ISO；原 `CNG-WFP-Lab` 保持 Off，`Before-WFP-Lab` 在创建时前后相同。

A.7.35–A.7.36 用户本机哈希核验：`D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso` 的 SHA-256 `B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0`，与微软官方 [Windows 11 下载页](https://www.microsoft.com/zh-cn/software-download/windows11) “简体中文 64-bit”相同。2026-10-28 用户真实读回 `VMTpmEnabled: "False"`，必须在 Windows 11 安装前补足该项。

微软文档：[Windows 11 虚拟机配置要求](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements)，[Set-VMKeyProtector](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmkeyprotector)，[Enable-VMTPM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/enable-vmtpm)，[Get-VMKeyProtector](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmkeyprotector)，[Get-VMSecurity](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmsecurity)。微软日本支持团队说明：PowerShell 启用 vTPM 前应先配置 Key Protector，Hyper-V 图形界面可能自动设置该保护器。

## 作用域与注意事项

此准备命令只对上述准确已存在 VM（先比对 Name + UUID）允许两项写入：`Set-VMKeyProtector -NewLocalKeyProtector` 和 `Enable-VMTPM`。本地 key protector 可能创建/依赖当前 HOST 的密钥或证书保护材料，**不是纯只读**；未来若跨宿主迁移、丢失本地保护材料，恢复/解锁可能失败；后续快照、备份和控制台恢复须独立演练。命令不输出、不上传任何 protector 数据。

命令预检准确 VM 身份、Off、Gen2、固定 4GiB RAM、零网卡、SecureBoot、唯一 VHDX、无挂载 ISO；检查原 VM 为 Off、无连接交换机且 `Before-WFP-Lab` 恰好一份；如该新 VM 已存在任何 key protector，将拒绝覆盖并返回错误以人工核验。如果写入中途失败，不回滚、不自动删除、不重复运行，保持新 VM Off，将完整错误带回。

**不触碰旧 VM 配置、旧检查点、vSwitch、HOST 网络/WFP/Firewall、Claude/Clash/WSL；不启动任何 VM，不安装/挂载 Windows ISO，不运行 WFP writer，也不会把这次启用冒充快照恢复已验证。**

## 用户 HOST 管理员 PowerShell 一次粘贴（尚未运行）

```powershell
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Hyper-V -ErrorAction Stop

    $name = 'CNG-A7-Disposable-Offline-20261028'
    $id = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
    $expectedDisk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028.vhdx'

    $vm = Get-VM -Name $name -ErrorAction Stop
    if ($vm.Id -ne $id -or [string]$vm.State -ne 'Off' -or $vm.Generation -ne 2) {
        throw 'A737_ABORT_VM_ID_STATE_OR_GENERATION_MISMATCH'
    }
    if (@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A737_ABORT_NEW_VM_HAS_NETWORK_ADAPTERS'
    }
    $mem = Get-VMMemory -VM $vm -ErrorAction Stop
    $fw = Get-VMFirmware -VM $vm -ErrorAction Stop
    if ($mem.Startup -ne 4GB -or $mem.DynamicMemoryEnabled -or [string]$fw.SecureBoot -ne 'On') {
        throw 'A737_ABORT_MEMORY_OR_SECUREBOOT_MISMATCH'
    }
    $disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($disks.Count -ne 1 -or
        -not [string]::Equals([string]$disks[0].Path,$expectedDisk,
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A737_ABORT_NEW_VM_DISK_IDENTITY_MISMATCH'
    }
    if (@(Get-VMDvdDrive -VM $vm -ErrorAction Stop |
         Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.Path) }).Count -ne 0) {
        throw 'A737_ABORT_ISO_ALREADY_ATTACHED'
    }

    $old = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldId = $old.Id
    $oldSnaps = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ([string]$old.State -ne 'Off' -or $oldSnaps.Count -ne 1 -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A737_ABORT_ORIGINAL_LAB_NOT_ISOLATED'
    }
    $oldSnapshotId = $oldSnaps[0].Id

    if ((Get-VMSecurity -VM $vm -ErrorAction Stop).TpmEnabled) {
        throw 'A737_ABORT_TPM_ALREADY_ENABLED_NO_SECOND_PROTECTOR'
    }

    # Never replace an existing protector. Its raw bytes stay in memory.
    $existingKP = Get-VMKeyProtector -VM $vm -ErrorAction Stop
    if ($null -ne $existingKP -and @($existingKP).Count -gt 0) {
        throw 'A737_ABORT_PREEXISTING_KEY_PROTECTOR_MANUAL_REVIEW'
    }

    # ONLY TWO INTENDED WRITES, scoped to the verified new disposable VM.
    Set-VMKeyProtector -VM $vm -NewLocalKeyProtector -ErrorAction Stop
    $afterKP = Get-VMKeyProtector -VM $vm -ErrorAction Stop
    if ($null -eq $afterKP -or @($afterKP).Count -eq 0) {
        throw 'A737_ABORT_NEW_LOCAL_KEY_PROTECTOR_NOT_READABLE'
    }
    Enable-VMTPM -VM $vm -ErrorAction Stop

    $afterVM = Get-VM -Name $name -ErrorAction Stop
    $afterSec = Get-VMSecurity -VM $afterVM -ErrorAction Stop
    $afterMem = Get-VMMemory -VM $afterVM -ErrorAction Stop
    if ($afterVM.Id -ne $id -or [string]$afterVM.State -ne 'Off' -or
        -not $afterSec.TpmEnabled -or $afterMem.Startup -ne 4GB -or
        $afterMem.DynamicMemoryEnabled -or
        @(Get-VMNetworkAdapter -VM $afterVM -ErrorAction Stop).Count -ne 0) {
        throw 'A737_ABORT_VTPM_OR_OFFLINE_POSTCHECK_FAILED'
    }

    $oldAfter = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldSnapsAfter = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ($oldAfter.Id -ne $oldId -or [string]$oldAfter.State -ne 'Off' -or
        $oldSnapsAfter.Count -ne 1 -or $oldSnapsAfter[0].Id -ne $oldSnapshotId -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A737_ABORT_ORIGINAL_LAB_POSTCHECK_FAILED'
    }

    Write-Host 'A737_VTPM_VERIFIED=True'
    Write-Host ('A737_VM_ID=' + [string]$afterVM.Id)
    Write-Host ('A737_VM_STATE=' + [string]$afterVM.State)
    Write-Host ('A737_VTPM_ENABLED=' + [string]$afterSec.TpmEnabled)
    Write-Host 'A737_NEW_LOCAL_KEY_PROTECTOR_PRESENT=True'
    Write-Host 'A737_NEW_VM_NETWORK_ADAPTERS=0'
    Write-Host 'A737_ORIGINAL_LAB_CHECKED_UNCHANGED=True'
    Write-Host 'A737_GUEST_WINDOWS_NOT_INSTALLED_YET=True'
    Write-Host 'A737_WFP_EXECUTION_AUTHORIZED=False'
    Write-Host 'A737_PRODUCTION_AUTHORIZED=False'
}
```

## 后续证据状态

本文件提交时，未在用户 HOST 执行上述命令，不能声称 `A737_VTPM_VERIFIED=True` 已出现。取得本机完整 `A737_...` 输出后才能把 TPM 配置记为 VERIFIED。若出现任何错误，尤其在第一个写入之后失败，**严禁自动重跑**；先查看当前真实 TPM/key protector 状态。下一步在当前已认证 ISO 上准备纯离线 Guest 安装，确认专用控制台和无 WFP 的独立 checkpoint 恢复演练。实际 WFP writer 始终另行审查、尚未许可，生产 NO-GO。

## A.7.37 中断后的真相与禁止项

用户 Windows 管理员 PowerShell 的实际结果只有 `A737_ABORT_PREEXISTING_KEY_PROTECTOR_MANUAL_REVIEW`。先前的 VM ID、关机、固定内存、零网卡、SecureBoot、唯一 VHDX、旧 Lab Off / 无连接 vSwitch / 独立检查点的预检通过。后续 `Set-VMKeyProtector`、`Enable-VMTPM` 和 post-check **没有发生**；不能把这些步骤标为执行失败或成功，也不能断言已存在有效的本地密钥保护器。

[微软 Get-VMKeyProtector](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmkeyprotector) 只声明读取 Key Protector；[微软 GuardedFabricTools 历史实现](https://github.com/microsoft/GuardedFabricTools/blob/master/ShieldedVMDeployment/ShieldedVMDeployment.psm1) 用 `$kp.Length -gt 4` 判断已配置，说明非空返回不必然表示实际保护器已配置。该仓库已归档，不能视作每个 Windows 构建的绝对保证。因此必须先在 HOST 上**只读**查看返回对象类型、长度及 TPM 状态，**不输出原始保护器字节、不上传证书/私钥**，再决定后续具体范围。更正审计记录不修改早前有 SHA 固定的 A733 源码。
