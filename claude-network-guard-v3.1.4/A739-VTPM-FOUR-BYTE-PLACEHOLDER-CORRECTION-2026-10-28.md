# A.7.39 — 四字节初始占位保护器的判定修正与限域 vTPM 配置

**2026-10-28 JST；HOST ACTION COMPLETED / VTPM VERIFIED：新 VM TPM True，Key Protector 长度 5207，VM Off/零网卡，原实验机核验不变；GUEST Windows NOT INSTALLED；WFP NOT_RUN；PRODUCTION NO-GO。**

> **此次 PowerShell 块已由用户在本机成功执行；不要重复运行或重复生成本地 Key Protector。** 下文原命令仅作为历史审计材料，ISO 后续安装阶段参见 A.7.40。

## 本机前置证据

A.7.37 旧命令在所有写入前触发 A737_ABORT_PREEXISTING_KEY_PROTECTOR_MANUAL_REVIEW；并未执行 Set-VMKeyProtector 或 Enable-VMTPM。A.7.38 用户本机只读诊断准确 VM ID 为 4fd64c9b-5e10-401a-a834-d3996200e315，Off、无网卡、虚拟 TPM False，Key Protector 返回 System.Byte[] 且长度正好 4 字节；没有输出原始保护器数据。旧 A.7.37 脚本不准重跑。

微软归档的 [GuardedFabricTools](https://github.com/microsoft/GuardedFabricTools/blob/master/ShieldedVMDeployment/ShieldedVMDeployment.psm1) 使用 `$kp.Length -gt 4` 判定已经配置实际保护器，说明非空四字节不等于必然已有有效保护器。这是强烈的兼容性线索，但不是跨宿主版本的形式证明。官方 [Set-VMKeyProtector](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmkeyprotector) 支持 -NewLocalKeyProtector；官方 [Enable-VMTPM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/enable-vmtpm) 支持指定 VM 对象。

已核对的 ISO：D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso；SHA-256 B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0 与微软公布的简体中文 x64 官方下载项一致。本次不挂载、不启动、不安装。

## 安全操作边界

本命令不是只读。只在精确 VM 名称+UUID、Off、Gen2、固定 4 GiB、SecureBoot On、单独 VHDX、零网卡、零 ISO、旧 Lab Off/快照/无已连接交换机核验后，且新 VM Key Protector 类型为 Byte[] 且长度恰好 4、TPM False 时，执行一次新 VM 本地保护器配置。读回长度大于 4 后才启用新 VM 的 vTPM，随后核对身份和旧 Lab 不变。

这会生成或依赖 HOST 的本地保护密钥材料，属于有状态配置，不是单纯读回；不要输出原始保护器字节，不要上传证书、私钥、PFX 或 VM 密钥材料。跨主机迁移、备份及恢复能力还需另行检验。任何报错或两项写入中的一项完成后中断，都不可重复执行整个块，不做猜测式清理；先只读核验。严禁修改原 CNG-WFP-Lab、HOST 网络、WFP/Firewall、Claude、Clash 或 WSL。

## Windows HOST 管理员 PowerShell 完整一次粘贴（尚未执行）

```powershell
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Hyper-V -ErrorAction Stop
    $name = 'CNG-A7-Disposable-Offline-20261028'
    $id = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
    $disk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028.vhdx'

    $vm = Get-VM -Name $name -ErrorAction Stop
    if ($vm.Id -ne $id -or [string]$vm.State -ne 'Off' -or $vm.Generation -ne 2) {
        throw 'A739_ABORT_WRONG_VM_ID_OR_STATE'
    }
    if (@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A739_ABORT_NEW_VM_NOT_OFFLINE'
    }
    $disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($disks.Count -ne 1 -or
        -not [string]::Equals([string]$disks[0].Path, $disk,
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A739_ABORT_VM_DISK_MISMATCH'
    }
    if (@(Get-VMDvdDrive -VM $vm -ErrorAction Stop |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.Path) }).Count -ne 0) {
        throw 'A739_ABORT_ISO_ALREADY_MOUNTED'
    }
    $mem = Get-VMMemory -VM $vm -ErrorAction Stop
    $fw = Get-VMFirmware -VM $vm -ErrorAction Stop
    if ($mem.Startup -ne 4GB -or $mem.DynamicMemoryEnabled -or
        [string]$fw.SecureBoot -ne 'On') {
        throw 'A739_ABORT_MEMORY_OR_SECUREBOOT_MISMATCH'
    }

    $old = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldId = $old.Id
    $snaps = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ([string]$old.State -ne 'Off' -or $snaps.Count -ne 1 -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A739_ABORT_OLD_LAB_NOT_ISOLATED'
    }
    $snapshotId = $snaps[0].Id

    if ((Get-VMSecurity -VM $vm -ErrorAction Stop).TpmEnabled) {
        throw 'A739_ABORT_TPM_ALREADY_ENABLED'
    }
    $kp = Get-VMKeyProtector -VM $vm -ErrorAction Stop
    if ($kp -isnot [byte[]] -or $kp.Length -ne 4) {
        throw 'A739_ABORT_KEY_PROTECTOR_NOT_EXACT_4_BYTE_PLACEHOLDER'
    }
    Write-Host 'A739_PREWRITE_ID_AND_FOUR_BYTE_CHECKS_PASSED=True'

    # Only these two commands may write; both target this exact new VM.
    Set-VMKeyProtector -VM $vm -NewLocalKeyProtector -ErrorAction Stop
    $afterKP = Get-VMKeyProtector -VM $vm -ErrorAction Stop
    if ($afterKP -isnot [byte[]] -or $afterKP.Length -le 4) {
        throw 'A739_ABORT_NEW_LOCAL_PROTECTOR_READBACK_FAILED_STOP_NO_RETRY'
    }
    $mid = Get-VM -Name $name -ErrorAction Stop
    if ($mid.Id -ne $id -or [string]$mid.State -ne 'Off' -or
        @(Get-VMNetworkAdapter -VM $mid -ErrorAction Stop).Count -ne 0) {
        throw 'A739_ABORT_VM_CHANGED_AFTER_KEY_WRITE_STOP_NO_RETRY'
    }
    Enable-VMTPM -VM $mid -ErrorAction Stop

    $afterVM = Get-VM -Name $name -ErrorAction Stop
    $afterSec = Get-VMSecurity -VM $afterVM -ErrorAction Stop
    $afterMem = Get-VMMemory -VM $afterVM -ErrorAction Stop
    $afterKey = Get-VMKeyProtector -VM $afterVM -ErrorAction Stop
    if ($afterVM.Id -ne $id -or [string]$afterVM.State -ne 'Off' -or
        -not $afterSec.TpmEnabled -or $afterMem.Startup -ne 4GB -or
        $afterMem.DynamicMemoryEnabled -or
        @(Get-VMNetworkAdapter -VM $afterVM -ErrorAction Stop).Count -ne 0 -or
        $afterKey -isnot [byte[]] -or $afterKey.Length -le 4) {
        throw 'A739_ABORT_VTPM_POSTCHECK_FAILED_STOP_NO_RETRY'
    }

    $oldAfter = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $snapsAfter = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ($oldAfter.Id -ne $oldId -or [string]$oldAfter.State -ne 'Off' -or
        $snapsAfter.Count -ne 1 -or $snapsAfter[0].Id -ne $snapshotId -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A739_ABORT_OLD_LAB_POSTCHECK_FAILED_STOP_NO_RETRY'
    }

    Write-Host 'A739_VTPM_VERIFIED=True'
    Write-Host ('A739_VM_ID=' + [string]$afterVM.Id)
    Write-Host ('A739_VM_STATE=' + [string]$afterVM.State)
    Write-Host ('A739_VTPM_ENABLED=' + [string]$afterSec.TpmEnabled)
    Write-Host ('A739_LOCAL_KEY_PROTECTOR_LENGTH=' + [string]$afterKey.Length)
    Write-Host 'A739_NEW_VM_NETWORK_ADAPTERS=0'
    Write-Host 'A739_OLD_LAB_UNCHANGED_CHECKS_PASSED=True'
    Write-Host 'A739_GUEST_WINDOWS_NOT_INSTALLED_YET=True'
    Write-Host 'A739_WFP_EXECUTION_AUTHORIZED=False'
    Write-Host 'A739_PRODUCTION_AUTHORIZED=False'
}
```

## 验收与后续

必须得到用户 Windows HOST 真正回传 A739_VTPM_VERIFIED=True、准确 VM ID、Off、TPM True、保护器长度 >4、零网卡、旧 Lab 核验通过，才能将 vTPM 记为 VERIFIED；本次 GitHub 文档及历史 CI 不会执行 Windows VM。

后续还必须离线安装 Guest Windows、独立 Hyper-V 控制台救援、建立干净快照且真实做无 WFP 恢复演练。A7-01 至 A7-13 WFP 实测仍未授权、未运行；生产 NO-GO。

## 本机真实执行结果（2026-10-28 JST；非 CI）

用户 Windows PowerShell 控制台逐字输出：

```text
A739_PREWRITE_ID_AND_FOUR_BYTE_CHECKS_PASSED=True
A739_VTPM_VERIFIED=True
A739_VM_ID=4fd64c9b-5e10-401a-a834-d3996200e315
A739_VM_STATE=Off
A739_VTPM_ENABLED=True
A739_LOCAL_KEY_PROTECTOR_LENGTH=5207
A739_NEW_VM_NETWORK_ADAPTERS=0
A739_OLD_LAB_UNCHANGED_CHECKS_PASSED=True
A739_GUEST_WINDOWS_NOT_INSTALLED_YET=True
A739_WFP_EXECUTION_AUTHORIZED=False
A739_PRODUCTION_AUTHORIZED=False
```

**结论：A.7.39 新 VM 本地 Key Protector 创建及虚拟 TPM 功能的独立读回 PASS。** 没有导出原始 Key Protector 或密钥信息；字节数 5207 只是长度，不能用来恢复密钥。新的 VM 仍 Off、零虚拟网卡，旧 `CNG-WFP-Lab` Off、零连接交换机，原 `Before-WFP-Lab` 检查点前后 ID 相符。并未实际启动 Windows/执行 WFP。ISO 的微软官方哈希先前已验证，下一步在离线状态只为准确新 VM 添加/配置 DVD，检查启动顺序，不接入网络。
