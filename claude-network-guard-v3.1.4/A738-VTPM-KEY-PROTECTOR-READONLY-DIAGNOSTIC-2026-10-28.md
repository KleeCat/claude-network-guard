# A.7.38 — A.7.37 预检中断：Key Protector 长度与类型的纯只读诊断

**2026-10-28 JST；HOST 诊断命令 PREPARED / NOT EXECUTED。A.7.37 已在任何 Set-VMKeyProtector/Enable-VMTPM 前中断。VTPM 未证实开启，ISO SHA 验证通过；Guest Windows/WFP 尚未执行，PRODUCTION NO-GO。**

## 事件证据

在既有新 VM `CNG-A7-Disposable-Offline-20261028`（准确 VM ID `4fd64c9b-5e10-401a-a834-d3996200e315`）执行 A.7.37 时，已完成身份/Off/Gen2/固定 4GiB/零网卡/ISO 未挂载/旧 Lab 原检查点等预检，随后 `Get-VMKeyProtector` 返回非空对象，触发：

```text
A737_ABORT_PREEXISTING_KEY_PROTECTOR_MANUAL_REVIEW
```

这是本地脚本主动抛错，**不是** `Set-VMKeyProtector`、`Enable-VMTPM` 的失败；这两条命令没有执行。不能因此声称保护器已经可用。先前 A.7.37 的非空判据过严。

[Microsoft GuardedFabricTools 历史源码](https://github.com/microsoft/GuardedFabricTools/blob/master/ShieldedVMDeployment/ShieldedVMDeployment.psm1) 在其 `ConvertTo-ShieldedVM` 函数中使用 `$kp = Get-VMKeyProtector -VM $VM` 后检查 `$kp.Length -gt 4` 判断“已经配置保护器”，而非用“非空”判定。**这是由已归档的微软历史实现推导的排障线索，并非保证所有宿主版本中长度 4 一定表示占位。** [Get-VMKeyProtector 官方命令文档](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmkeyprotector) 只说明读取保护器，不证明其字节的有效性。无用户实际长度前不得重新设置或覆盖。

## HOST 只读诊断：仅显示类型/长度/布尔状态，不显示密钥数据

在管理员 Windows PowerShell 中一次粘贴：

```powershell
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Hyper-V -ErrorAction Stop
    $vm = Get-VM -Name 'CNG-A7-Disposable-Offline-20261028' -ErrorAction Stop
    if ($vm.Id -ne [guid]'4fd64c9b-5e10-401a-a834-d3996200e315' -or
        [string]$vm.State -ne 'Off' -or $vm.Generation -ne 2 -or
        @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A738_ABORT_VM_ID_STATE_OR_OFFLINE_MISMATCH'
    }

    # Never echo, hash, format or export the raw key protector.
    $kp = Get-VMKeyProtector -VM $vm -ErrorAction Stop
    $kpType = if ($null -eq $kp) { 'NULL' } else { $kp.GetType().FullName }
    $kpLength = if ($null -eq $kp) { 0 }
                elseif ($kp -is [System.Array]) { $kp.Length }
                else { -1 }
    $lengthHint = if ($kpLength -eq 0) { 'NO_BYTES_RETURNED' }
                  elseif ($kpLength -eq 4) { 'FOUR_BYTE_PLACEHOLDER_CANDIDATE' }
                  elseif ($kpLength -gt 4) { 'CONFIGURED_PROTECTOR_CANDIDATE' }
                  else { 'UNEXPECTED_TYPE_OR_LENGTH_MANUAL_REVIEW' }

    $security = Get-VMSecurity -VM $vm -ErrorAction Stop
    $vmAfter = Get-VM -Name $vm.Name -ErrorAction Stop
    if ($vmAfter.Id -ne $vm.Id -or [string]$vmAfter.State -ne 'Off' -or
        @(Get-VMNetworkAdapter -VM $vmAfter -ErrorAction Stop).Count -ne 0) {
        throw 'A738_ABORT_VM_POSTCHECK_MISMATCH'
    }

    Write-Host 'A738_READONLY_DIAGNOSTIC_BEGIN'
    [pscustomobject][ordered]@{
        VMId = [string]$vmAfter.Id
        VMState = [string]$vmAfter.State
        NetworkAdapterCount = @(Get-VMNetworkAdapter -VM $vmAfter -ErrorAction Stop).Count
        VMTpmEnabled = [string]$security.TpmEnabled
        KeyProtectorReturnedType = $kpType
        KeyProtectorLength = $kpLength
        LengthHintNotProof = $lengthHint
        RawProtectorDataPrinted = $false
    } | ConvertTo-Json -Depth 3
    Write-Host 'A738_READONLY_DIAGNOSTIC_END'
}
```

- `KeyProtectorLength=4`：是默认占位候选，不等于“可用的已配置保护器”；之后再准备严格安全门禁，只针对本新 VM 设置一次本地保护器并验证（另需实际 HOST 执行）。
- `KeyProtectorLength>4`：可能存在真实保护器，**不覆盖、不重建、不盲目重跑**；只读审查 VM 安全标志与保护器来源。
- 其它长度、返回类型或异常：标记 UNKNOWN，先保留现状。

**目前必须由用户在自己的 HOST 执行一次纯只读诊断并返回标记间 JSON；不能上传原始 Key Protector、证书私钥、PFX 或 VM 保存状态。** 没有安装系统，vTPM 尚未核验，不能将实验安全门禁提前置为通过。
