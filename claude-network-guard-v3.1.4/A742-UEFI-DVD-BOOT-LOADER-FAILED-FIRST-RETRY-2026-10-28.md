# A.7.42 — Hyper-V UEFI DVD The boot loader failed：最小重试与诊断分流

**2026-10-28 JST；首次 DVD 引导失败的排障记录已关闭为 RESOLVED_BY_SUBSEQUENT_INSTALLER_BOOT：用户之后进入 Windows 11 安装器、完成 OOBE；A.7.43 Guest 26300.9457/零网卡读回 PASS。具体 UEFI 失败根因未被独立证实；恢复演练/WFP 仍 NOT_RUN，PRODUCTION NO-GO。**

## 实际现场证据（来自操作者提供的 VMConnect 截图）

- VMConnect 窗口标题为 `localhost 上的 CNG-A7-Disposable-Offline-20261028 - 虚拟机连接`，准确对象是新 VM。
- UEFI 屏幕为 `Virtual Machine Boot Summary`；`1. SCSI DVD (0,1) The boot loader failed`；`2. SCSI Disk (0,0) The boot loader did not load an operating system`。
- 没有 Windows Setup 欢迎屏幕/安装进度。全新虚拟硬盘尚未安装系统，第二条不能推断磁盘故障。
- A.7.40 已由宿主本机实测，ISO SHA256 与微软官方简体中文 x64 下载项匹配、DVD SCSI (0,1) 挂载准确 ISO、UEFI 首启动设备 ID 等于新 DVD ID、VM Off 零网卡。A.7.39 已证实 vTPM True；当前截图不能单独证明证书不匹配，也不能证明先前有/没有看到任意键启动提示。

## 优先级一：只在本次一次性新 VM 中重试 DVD 按键引导（需要用户 GUI 操作）

在当前准确新 VM 的 VMConnect 窗口点击 **操作(A) → 重置**，在虚拟机画面重新刷新时确保 VMConnect 键盘焦点，立即连续按几次空格；若出现 `Press any key to boot from CD or DVD...`，须在提示消失之前按键。只进行一次受限重试，首屏若进入 Windows 安装器则停止并截图，暂不操作任何分区/安装按钮。

依据：[Microsoft Q&A 同症状讨论](https://learn.microsoft.com/en-us/answers/questions/826745/hyper-v-windows-2022-boot-loader-error)，包括 Hyper-V Generation 2 的短暂按键提示被错过后显示 `The boot loader failed`，许多案例通过按空格引导；这是一种可验证假设，并非本次故障根因已经证实。无需取消 SecureBoot、切 Gen1、变更 ISO 或建立网络。

## 优先级二：仅在一次重试仍失败时执行只读诊断

重新看到相同页面后不反复重置或强制关闭安全功能，也不重建 VM。只读查询新 VM 的 `Get-VMFirmware` 所报告 `SecureBoot`、`SecureBootTemplate` 与启动设备信息，以及 HOST Windows 的 OS Build；如存在 2023 Secure Boot CA 兼容问题，则须调查宿主 Windows/Hyper-V 固件模板与安装介质签名的相容性，不自行改信任证书或禁用 Secure Boot。微软 2026 年正在将 2011 版 Secure Boot CA 迁移到 2023 版；见 [Windows Secure Boot 证书更新](https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-security/update-secure-boot-certificates) 与 [Windows 11 25H2+ UEFI CA 2023 指引](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-secure-boot-key-creation-and-management-guidance?view=windows-11)。

只读查询模板（并非修复，**仅在重试失败时**）：

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $vm = Get-VM -Name 'CNG-A7-Disposable-Offline-20261028' -ErrorAction Stop
    if ($vm.Id -ne [guid]'4fd64c9b-5e10-401a-a834-d3996200e315' -or
        @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A742_ABORT_WRONG_VM_OR_NETWORK_CHANGED'
    }
    $fw = Get-VMFirmware -VM $vm -ErrorAction Stop
    [pscustomobject]@{
        VMName = $vm.Name
        VMId = [string]$vm.Id
        VMState = [string]$vm.State
        VMGeneration = $vm.Generation
        VMNetworkAdapters = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count
        SecureBoot = [string]$fw.SecureBoot
        SecureBootTemplate = [string]$fw.SecureBootTemplate
        FirstBootType = [string]@($fw.BootOrder)[0].BootType
        HostOSBuild = [Environment]::OSVersion.Version.ToString()
    } | Format-List
}
```

注意 `Get-VMFirmware.SecureBootTemplate` 是当前 Hyper-V 模板设置，**不是**对虚拟机实际安全启动证书数据库的完整枚举，也不能凭模板名称直接认定具体 Boot Manager 的签名好坏。不要从 HOST 的 `Get-SecureBootUEFI` 输出推断 Guest UEFI 内部数据库。

## 安全边界和后续证据

本阶段唯一运行态操作是用户手动对准确新 VM 重置，以捕获极短的 DVD 按键启动提示；从当前截图判断原 `CNG-WFP-Lab` 未被涉及，先前 A.7.40 旧 Lab 检查点核验 PASS。后续诊断只读。新 VM 仍不允许任何网卡/vSwitch、主机防火墙和 WFP 写入、实际 Claude/Clash/WSL 修改。若再次失败，需回传画面与上述只读诊断输出；如出现 Windows Setup 首屏，回传截图再进入离线安装引导。未经下游独立审核，不应启用 WFP writer。

## 后续实测（历史分流已经终结）

用户后续 VMConnect 截图明确显示从相同 DVD ISO 启动的 Windows 11 安装器；成功创建 Windows 11 专业版本地账户并进入桌面，最终通过 [A.7.43 PowerShell Direct](A743-HOST-POWERSHELL-DIRECT-OFFLINE-GUEST-VERIFICATION-2026-10-28.md) 实测 build `26300.9457`，Guest/Host 零网卡。首次 UEFI Boot Summary 的报错不再构成安装阻碍；**不要再重置、不用更改 Secure Boot 模板、不再做 ISO 故障排除**。下一阶段 [A.7.44](A744-CLEAN-OFFLINE-CHECKPOINT-PREPARATION-2026-10-28.md) 正常关机、弹出 ISO、建立干净回滚点，尚待用户本机执行。成功进入安装器本身不能证明首次失败具体原因就是没按空格。
