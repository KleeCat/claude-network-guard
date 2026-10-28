# A.7.35 — 新 VM 零网卡复核与 Windows 11 离线 ISO 盘点

**2026-10-28 JST；ISO_INVENTORIED / ISO_HASH_VERIFIED_AGAINST_MICROSOFT_OFFICIAL / VTPM_DISABLED / GUEST_OS_NOT_INSTALLED / WFP_NOT_RUN / PRODUCTION_NO_GO。**

## 本机已执行的只读核验

用户实际运行前阶段提供的 A735 PowerShell 块：先按 `CNG-A7-Disposable-Offline-20261028`、准确 VM ID `4fd64c9b-5e10-401a-a834-d3996200e315` 重新核对该 VM 为 `Off`、零虚拟网络适配器，再只读递归枚举 `D:\ISO` 下的 `.iso` 文件。终端输出：

```text
A735_ISO_INVENTORY_BEGIN
Name: Windows11_Client_x64_zh-cn_26300_9457.iso
FullName: D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso
SizeGiB: 8.49
LastWriteTime: /Date(1792460910334)/
A735_ISO_INVENTORY_END
A735_VM_OFF_AND_ZERO_NETWORK_VERIFIED=True
```

**成立的结论：**该路径出现一份候选 ISO；执行期间新 VM 的准确 ID、关机及零网卡门禁通过。尚未计算该本机 ISO 的 SHA-256、核实文件字节身份、安装介质内容、下载来源、Windows 客机的 TPM，也未挂载 ISO、安装或开机。

## 官方版本与固定校验基准（仅作为下一次本机 SHA 比对依据）

- [微软 Windows 11 发布状态](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) 将 Windows 11 26H2 初始正式版本列为 2026-09-29、OS Build `26300.9457`；该版本与文件名匹配，但不能凭文件名证明镜像真实。
- [微软 Windows 11 简体中文官方 ISO 下载页](https://www.microsoft.com/zh-cn/software-download/windows11)（2026-10-28 检索）对 **简体中文 64-bit** ISO 公示 SHA-256：`B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0`。此条目是标准多版本 x64 ISO；**不能混用**“家庭版仅限中国”、“专业中文版”或 Enterprise Evaluation 等其它映像的哈希。
- 微软 [Get-FileHash](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash?view=powershell-5.1) 允许用 SHA256 计算本机文件内容摘要；只有实测值和可信官方基准完全一致，才可以认定本文件字节与官方版本对应。当前**没有用户本机哈希结果**，不得写成已验证。
- [微软 Windows 11 虚拟机要求](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements)：Hyper-V 运行 Windows 11 要求 Gen2、至少 64GB 存储、4GB RAM、2 vCPU、Secure Boot **和虚拟 TPM**。前五项及 Secure Boot 已由前序创建配置核验，**vTPM 尚无读回**；下方用官方 [Get-VMSecurity](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmsecurity) 只读查询。

## 下一步 A.7.36：本机只读 ISO SHA-256 + 虚拟 TPM 状态

这段命令**尚未执行**；只读取指定本机 ISO 与已创建的准确 VM，不挂载磁盘、不运行 `setup.exe`、不创建或连接网卡、不开 VM、不修改系统/TPM、完全不接触旧 Lab。对 8.49 GiB 文件执行完整哈希读取；若哈希不符或 TMP 关闭，不自动修正/安装。

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $name = 'CNG-A7-Disposable-Offline-20261028'
    $id = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
    $vm = Get-VM -Name $name -ErrorAction Stop
    if ($vm.Id -ne $id -or [string]$vm.State -ne 'Off' -or $vm.Generation -ne 2 -or
        @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A736_ABORT_VM_ID_STATE_GENERATION_OR_NETWORK_MISMATCH'
    }
    $memory = Get-VMMemory -VM $vm -ErrorAction Stop
    if ($memory.Startup -ne 4GB -or $memory.DynamicMemoryEnabled) {
        throw 'A736_ABORT_FIXED_MEMORY_MISMATCH'
    }
    $path = 'D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso'
    $item = Get-Item -LiteralPath $path -ErrorAction Stop
    if ($item -isnot [System.IO.FileInfo]) { throw 'A736_ABORT_ISO_NOT_FILE' }
    $expected = 'B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0'
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
    $security = Get-VMSecurity -VM $vm -ErrorAction Stop
    $tpm = if ($null -eq $security.PSObject.Properties['TpmEnabled']) {
        'UNKNOWN'
    } else {
        [string]$security.TpmEnabled
    }
    $vmAfter = Get-VM -Name $name -ErrorAction Stop
    if ($vmAfter.Id -ne $id -or [string]$vmAfter.State -ne 'Off' -or
        @(Get-VMNetworkAdapter -VM $vmAfter -ErrorAction Stop).Count -ne 0) {
        throw 'A736_ABORT_POSTCHECK_VM_CHANGED'
    }
    Write-Host 'A736_READONLY_PREFLIGHT_BEGIN'
    [pscustomobject][ordered]@{
        ISOName = $item.Name
        ISOSizeGiB = [math]::Round($item.Length / 1GB, 3)
        ISOSHA256 = $actual
        MicrosoftOfficialZHx64SHA256 = $expected
        ISOHashMatchesMicrosoft = ($actual -eq $expected)
        VMId = [string]$vmAfter.Id
        VMState = [string]$vmAfter.State
        VMNetworkAdapters = @(Get-VMNetworkAdapter -VM $vmAfter -ErrorAction Stop).Count
        VMTpmEnabled = $tpm
    } | ConvertTo-Json -Depth 3
    Write-Host 'A736_READONLY_PREFLIGHT_END'
}
```

下一步判断：仅当 `ISOHashMatchesMicrosoft=true` 且虚拟 TPM 状态可确认，才进入安装前配置评审；若 `VMTpmEnabled=false`，先审查**仅对准确新 VM** 生成 Local Key Protector 与启用 vTPM 的方案，保存恢复能力要求，再执行。`Get-VMSecurity` 返回 `UNKNOWN` 时不作推测。除 ISO 外客机未安装，尚无干净检查点与独立离线恢复演练。

**当前仍不批准 WFP writer、真实 Claude/Clash/WSL/HOST 网络修改、创建 vSwitch、原 CNG-WFP-Lab 启动/修改。原 VM 的 Before-WFP-Lab 快照保留。**

## A.7.36 — 用户本机后续实测（2026-10-28 JST）

操作者按照本文件给出的只读 A736 检查，针对准确 VM ID `4fd64c9b-5e10-401a-a834-d3996200e315` 及 `D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso` 提供本机 PowerShell 完整输出（非 CI 生成）：

```json
{
  "ISOName": "Windows11_Client_x64_zh-cn_26300_9457.iso",
  "ISOSizeGiB": 8.487,
  "ISOSHA256": "B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0",
  "MicrosoftOfficialZHx64SHA256": "B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0",
  "ISOHashMatchesMicrosoft": true,
  "VMId": "4fd64c9b-5e10-401a-a834-d3996200e315",
  "VMState": "Off",
  "VMNetworkAdapters": 0,
  "VMTpmEnabled": "False"
}
```

重新访问微软官方 [Windows 11 下载页](https://www.microsoft.com/zh-cn/software-download/windows11) 已证实“简体中文 64-bit” SHA-256 与本机值完全一致，区别于家庭版（仅限中国）及专业中文版的各自哈希。**ISO 字节匹配微软公布的这一镜像哈希：PASS；vTPM: OFF / NOT READY。**

### 仍待完成

按 [微软 Hyper-V Windows 11 虚拟机最低要求](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements)，需 Secure Boot + vTPM。此次未执行任何写入；下一步按准确 VM ID 加本地 key protector，启用 vTPM，并再次从 `Get-VMSecurity` 核实；该动作影响新 VM 的密钥保护配置，可能创建宿主机本地保护材料，不是只读操作。参考 [微软 Set-VMKeyProtector](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmkeyprotector)、[Enable-VMTPM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/enable-vmtpm)。

**注意：前文 A.7.36 代码块属于历史预检脚本，已实际执行；不要重新运行作为创建/TPM 开启指令。本阶段 vTPM 尚未执行，尚未安装 Guest Windows，也没有任何快照恢复或 WFP 证据。**
